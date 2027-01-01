---
title: Mock Central API Server
package: test/e2e/mockapi
feature: PXD-0037
---

# Mock Central API Server

A fixture-based mock of the Central API for end-to-end testing. Returns static responses that are wire-compatible with `internal/api` types, enabling CI pipelines to validate plexd's registration, heartbeat, reconciliation, and SSE logic without a production control plane.

## Configuration

| Option | Flag | Environment Variable | Default | Description |
|--------|------|---------------------|---------|-------------|
| Listen address | `-addr` | — | `:0` | TCP address (`host:port`) to listen on |
| TLS listen address | `-tls-addr` | — | `:8443` | TLS address (`host:port`) for local endpoint handlers |
| Control plane TLS listen address | `-api-tls-addr` | none | empty | TLS address (`host:port`) that serves the control plane API, the same handler as `-addr`, with the [CA-signed certificate](#tls-listener-local-endpoints). Empty runs no such listener |
| DNS stub listen address | `-dns-addr` | none | empty | UDP and TCP address (`host:port`) of the [DNS stub](#dns-stub), which also serves the DNS-SD domains of [`PUT /test/dnssd/{domain}`](#put-test-dnssd-domain). Empty runs no stub and binds no DNS socket, and the `/test/dnssd` routes answer `503` |
| NTP stub listen address | `-ntp-addr` | none | empty | UDP address (`host:port`) of the [NTP stub](#ntp-stub). Empty runs no stub and binds no NTP socket, and [`POST /test/configure-ntp`](#post-test-configure-ntp) and [`GET /test/ntp`](#get-test-ntp) answer `503` |
| Proxy listen address | `-proxy-addr` | none | empty | TCP address (`host:port`) of a plain [CONNECT proxy](#get-test-proxy) in front of the `-api-tls-addr` listener. Empty runs no such proxy |
| TLS proxy listen address | `-proxy-tls-addr` | none | empty | TLS address (`host:port`) of a second CONNECT proxy, which presents the [CA-signed certificate](#tls-listener-local-endpoints). Empty runs no such proxy |
| Proxy target | `-proxy-target` | none | empty | The only `host:port` both proxies and the [uplink stand-ins](#put-test-uplink-standins-name) admit in a CONNECT. Empty admits any at the proxies, and leaves the stand-ins unavailable |
| Proxy credentials | `-proxy-credentials` | none | empty | The `user:password` both proxies ask for. Empty asks for none |

The binary prints `MOCKAPI_ADDR=<address>` to stdout on startup, which allows test scripts to discover the dynamically assigned port when using `:0`.

## Authentication

Every route under `/v1/` is served behind a bearer-envelope gate, with two exemptions: `POST /v1/register` (`security: []` in the spec — a node has no credential before it registers) and `GET /v1/health` (the readiness probe the compose healthcheck dials). The `/test/`, `/releases/`, `/downloads/plexd/` and `/exec-output/` surfaces are fixture scaffolding, a download mirror and a presigned upload; none of them carries a bearer.

An authenticated route admits exactly one credential, the NSK bearer envelope the agent assembles after registration:

```
Authorization: Bearer nsk_<env>_<base64url(node_id_bytes(16) || nsk_bytes(32))>
```

The payload is unpadded base64url, whose alphabet includes `-` and `_` — the separator parse therefore splits on the first two underscores only. The `<env>` segment must be non-empty but is not otherwise checked: the gate's authority is the payload, which must name this node (`mockNodeID`) and carry its secret key (`mockNSK`). Anything else — no header, a non-Bearer scheme, the raw standard-base64 nsk, a padded or short payload, another node's id or key — is refused with `401` and an `application/problem+json` body, and increments `unauthorized_count`.

The gate exists because its absence hid a shipped defect: the mock used to admit any credential and check only the node id in the URL, so the whole suite stayed green through two releases in which the agent presented the raw nsk and every deployed node was refused by the real control plane (issues #56, #60). A fixture that accepts anything cannot fail on the one thing every deployed node depends on.

### Request validation the fixture enforces

The mock refuses what the real handlers refuse, because a fixture that accepts
more than the contract hides exactly the defects the suite exists to catch. The
first three gates were added after a release shipped past them; the handshake
report, the edge PSK route, the endpoint candidates route, the hook version
route, the policy status report, the ingress status report, the user access
status report, the desktop status report, the desktop relay status report, the
relay offer and the time server status report were gated from the start:

- **`PUT /v1/nodes/{id}/capabilities`** caps the body at 1 MiB
  (`413 capabilities_body_too_large`), strict-decodes a `CapabilityManifestRequest`
  (`DisallowUnknownFields`) and enforces its invariants: a non-empty
  `binary_version`, a `binary_checksum` that decodes to exactly 32 bytes of
  standard-padded base64, a canonical `SHA256:<base64>` fingerprint when present,
  and `declared_hooks` that are unique, named with no NUL, and carry a 32-byte
  digest. A hex digest decodes to 48 bytes and is refused with
  `binary_checksum_invalid`; a gzip-compressed body fails the decode, as it does
  upstream. The fixture used to decode into whatever shape the agent sent and
  count it. A declared hook's metadata stays inside the contract's limits: a
  `description` of at most 4096 characters, a `sandbox_level` of at most 64, a
  `timeout_seconds` from 0 to 86400, and parameters with names that are not blank
  and not repeated, with `name`, `type`, `default`, and `description` at most 4096
  characters each. Characters are code points, a NUL in any of these strings is
  refused, and `"parameters": null` counts as none. A violation answers
  `400 declared_hook_invalid`, or `400 declared_hooks_too_many` past 64 parameters.
  A declared hook marks a rolled-out script as the contract's Published hooks
  section asks: `source` is absent, `local` or `rollout`, and `version` is
  required with `rollout`, refused on any other entry, and from 1 to 2147483647,
  each breach answering `400 declared_hook_invalid`. The decode into plexd's own
  type reads an explicit `"source": ""` as absent and `"version": 0` as no
  version. More than 64 `hook_rollout_errors` entries answer
  `400 hook_rollout_errors_too_many`, and an entry whose name is off the grammar
  `^[a-z0-9][a-z0-9_-]{0,62}$`, whose version is outside 1 to 2147483647, whose
  code does not match `^[a-z0-9_]{1,64}$`, or whose detail is over 1024 code
  points or holds a NUL answers `400 hook_rollout_error_invalid`. Any code inside
  the pattern passes, not only the four the contract documents.
  The two advertised inventories are checked after that, `plexd_hooks` first, and
  a violation is answered `422` with the contract's code: `plexd_hook_invalid`
  (empty name, non-canonical `image_digest`, negative `timeout_seconds`),
  `plexd_hook_duplicate`, `plexd_hooks_too_many` (over 128),
  `builtin_action_invalid` (empty action or parameter name, or a parameter
  declared twice), `builtin_action_duplicate`, and `builtin_actions_too_many`
  (over 128 actions, or over 64 parameters on one). An action whose `parameters`
  is `null` counts as having none.
- **`POST /v1/nodes/{id}/audit`** admits only the contract's closed source enum,
  `auditd` and `k8s`. The fixture used to also admit `plexd`, so a batch the real
  ingest gate refuses whole with `400 ingest_batch_malformed` was accepted here.
- **`POST /v1/nodes/{id}/integrity-violations`** caps the body at 32 KiB
  (`413 integrity_violations_body_too_large`), strict-decodes an
  `IntegrityViolationsRequest`, and enforces the batch bounds
  (`integrity_violations_empty`, `integrity_violations_too_many`) plus every
  per-entry invariant: the closed `kind` and `detected_by` enums, a non-empty
  `artifact_id`, 32-byte base64 digests for the checksum kinds, canonical
  `SHA256:<base64>` fingerprints for the host-key kind, and the per-kind guard
  that refuses a checksum entry carrying a fingerprint or the reverse. Success
  answers `200` with an `IntegrityViolationsResponse`, not `204`.

  This one was worse than the other two: the fixture registered the agent's own
  route (`/v1/nodes/{id}/integrity/violations`, which the contract does not
  serve) and decoded the agent's own shape, so the agent's reports agreed with
  the fixture and with nothing else. A violation never fires during an e2e run,
  so this handler is the only place the divergence can be caught.
- **`POST /v1/nodes/{id}/handshakes`** caps the body at 1 MiB
  (`413 handshake_report_too_large`) and strict-decodes it into mock-local
  pointer types, so a missing field is told apart from a zero one. It answers in
  the contract's gate order: `400 malformed_handshake_report` for a missing or
  zero `observed_at`, a missing or `null` `peers`, more than 4096 entries, a
  `peer_node_id` that is missing, not a UUID or all zeros, an age that is missing
  or outside 0..2147483647, an `rtt_microseconds` outside 1..2147483647, a
  `shared_subnets` list of more than 256 entries or with an entry that is no
  network prefix or repeats an earlier one, or a repeated `peer_node_id`; then
  `400 handshake_clock_skew` for an `observed_at` more than 60s from the mock's
  clock; then `400 handshake_endpoint_unparseable` for an `endpoint` that is
  missing, has port 0, an unspecified address or a zone. `rtt_microseconds` and
  `shared_subnets` are optional: an entry without them or with `null` passes,
  and so does `"shared_subnets": []`. A report naming no
  fixture peer is still accepted: its entries count as `ignored`, as upstream.
  See [the route](#post-v1-nodes-id-handshakes) for the full order.
- **`GET /v1/nodes/{id}/peers/{peer_node_id}/psk`** answers
  `403 node_id_mismatch` for an `id` other than the registered node, then
  `404 peer_not_found` for a `peer_node_id` that is not one of the two fixture
  peers or names the node itself. Only a request that passes both gets an
  envelope. See [the route](#get-v1-nodes-id-peers-peer-node-id-psk).
- **`PUT /v1/nodes/{id}/endpoint-candidates`** caps the body at 4 KiB
  (`413 endpoint_candidates_body_too_large`) and strict-decodes it into
  mock-local pointer types, so a missing or `null` member is refused as missing
  rather than passing as a zero value. It answers in the contract's gate order:
  `400 malformed_endpoint_candidates` for invalid JSON, an unknown field, a
  missing or `null` `candidates`, a missing or zero `reported_at`, more than 8
  entries, or an entry spelled exactly like an earlier one; then
  `400 endpoint_clock_skew` for a `reported_at` more than 60s from the mock's
  clock; then `400 endpoint_candidate_unparseable` for an entry that fails
  `netip.ParseAddrPort`, has port 0 or a zone, or names a loopback, link-local,
  multicast or unspecified host. An empty array is accepted. See
  [the route](#put-v1-nodes-id-endpoint-candidates).
- **`PUT /v1/nodes/{id}/policy-status`** caps the body at 1 MiB
  (`413 policy_status_body_too_large`) and strict-decodes it into mock-local
  pointer types, so a missing or `null` member is told apart from a zero one.
  It answers `400 malformed_policy_status` for what the JSON decoder refuses:
  an empty body, one that is not one JSON object, a member of the wrong JSON
  type (a `policy_id` or `revision_id` that is not a UUID string and a counter
  above the int64 range included), an unknown member, or data after the
  report. It answers `400 invalid_policy_status`, with a `detail` naming the
  member, for a required member that is missing or `null`, an `enforcement`
  outside `enforcing`, `disabled` and `unavailable`, a `fingerprint` that is
  not 32 bytes of standard base64, a negative counter, a zero `policy_id` or
  `revision_id`, `revisions` not strictly ascending by `policy_id` or longer
  than 4096 pairs, and a `reason` that is empty, over 1024 bytes or holds a
  control character. The `200` answer derives the status against the policy
  block the fixture serves, so the agent's report reads `applied` only when
  it echoes that block. See [the route](#put-v1-nodes-id-policy-status).
- **`PUT /v1/nodes/{id}/ingress-status`** caps the body at 2 MiB
  (`413 ingress_status_body_too_large`) and strict-decodes it into a
  mock-local struct whose `state` is a pointer, then each rule entry, each
  of its target entries and each of its refusal entries on its own. It
  answers
  `400 malformed_ingress_status` for a body that is empty or not one JSON
  object, an unknown member, data after the report, a missing or `null`
  `state` (`detail` `state is missing`), a `state` outside `enabled` and
  `opted_out` (`detail` `state is not one of enabled and opted_out`), more
  than 1,024 entries, an entry whose member breaks its own rule, more than 8
  target entries, a target entry whose member breaks its own rule, a
  `client_auth_enforced` that is no boolean, a `client_refusals` that is no
  array or holds more than 8 entries, and a refusal entry that is no object,
  carries an unknown member or whose `reason` or `age_seconds` breaks its
  rule; and `400 invalid_ingress_status` for an opted-out report with
  entries, a repeated `id`, an entry that breaks the presence rules, target
  entries beside an entry that does not listen, a repeated target `node_id`
  and `port`, a target entry that breaks the presence rules of a target, a
  `client_auth_enforced` of `true` beside an entry that does not listen,
  refusal entries beside a `client_auth_enforced` that is not `true`, and a
  repeated refusal `reason`. See
  [the route](#put-v1-nodes-id-ingress-status).
- **`PUT /v1/nodes/{id}/user-access-status`** caps the body at 64 KiB
  (`413 user_access_status_body_too_large`) and strict-decodes it into a
  mock-local struct whose `state` is a pointer, then each provider entry on its
  own. It answers `400 malformed_user_access_status` for a body that is not
  one JSON object, an unknown member, data after the report, a missing or
  `null` `state`, a `state` outside `enabled` and `opted_out`, more than 256
  entries, an entry whose member breaks its own rule, and an entry that breaks
  the presence rules of its `health`; and `400 invalid_user_access_status` for
  an opted-out report with entries and a repeated `id`. See
  [the route](#put-v1-nodes-id-user-access-status).
- **`PUT /v1/nodes/{id}/site-to-site-status`** caps the body at 64 KiB
  (`413 site_to_site_status_body_too_large`) and strict-decodes it into a
  mock-local struct whose `state` is a pointer, then each tunnel entry on its
  own. It answers `400 malformed_site_to_site_status` for a body that is not
  one JSON object, an unknown member, data after the report, a missing or
  `null` `state`, a `state` outside `enabled` and `opted_out`, more than 256
  entries, an entry whose member breaks its own rule, and an entry that breaks
  the presence rules of its `health`; and `400 invalid_site_to_site_status` for
  an opted-out report with entries and a repeated `id`. See
  [the route](#put-v1-nodes-id-site-to-site-status).
- **`PUT /v1/nodes/{id}/desktop-status`** answers `403 node_id_mismatch` for an
  `id` other than the registered node, caps the body at 4 KiB
  (`413 desktop_status_body_too_large`) and strict-decodes it. It answers
  `400 malformed_desktop_status_request` for a body that is not one JSON object
  of the declared member types, an unknown member, and data after the report;
  and `400 invalid_desktop_status` for a missing or `null` `state`, a `state`
  outside `enabled` and `opted_out`, an unknown or repeated mode, an `enabled`
  report without a mode and an `opted_out` one with a mode. See
  [the route](#put-v1-nodes-id-desktop-status).
- **`PUT /v1/nodes/{id}/desktop-relay-status`** answers `403 node_id_mismatch`
  for an `id` other than the registered node, caps the body at 4 KiB
  (`413 desktop_relay_status_body_too_large`) and strict-decodes it. It answers
  `400 malformed_desktop_relay_status_request` for a body that is not one JSON
  object of the declared member types, an unknown member at the top or inside
  `tls`, and data after the report; and `400 invalid_desktop_relay_status` for
  a missing `state`, a `state` outside `serving`, `bind_failed` and
  `opted_out`, a `udp_port` or `tls` on `opted_out`, a missing `udp_port`
  otherwise, a port outside 1 to 65535, and a `tls` member that breaks its own
  rules. See [the route](#put-v1-nodes-id-desktop-relay-status).
- **`GET /v1/nodes/{id}/sessions/{sid}/desktop-relays`** answers
  `403 node_id_mismatch` for an `id` other than the registered node,
  `400 invalid_session_id` for the zero UUID, `404 session_not_found` for an
  id that resolves to no `desktop` session, and `409 session_already_revoked`
  for a desktop session that drained out of the sessions block or expired. See
  [the route](#get-v1-nodes-id-sessions-sid-desktop-relays).
- **`PUT /v1/nodes/{id}/time-server-status`** answers `403 node_id_mismatch`
  for an `id` other than the registered node, caps the body at 4 KiB
  (`413 time_server_status_body_too_large`) and strict-decodes it. It answers
  `400 malformed_time_server_status` for a body that is not one JSON object
  carrying only `state`, and for a `state` that is missing or outside its five
  values. See [the route](#put-v1-nodes-id-time-server-status).
- **`GET /v1/nodes/{id}/hooks/{name}/versions/{version}`** answers
  `403 node_id_mismatch` for an `id` other than the registered node, then
  `404 hook_not_assigned` for a pair the state fixture's `hooks` block does not
  list or no configured version matches, as the control plane serves only what
  a rollout assigns the node. See
  [the route](#get-v1-nodes-id-hooks-name-versions-version).

### `GET /test/bearer`

Returns the envelope an authenticated route admits, so a test script that drives one itself does not hardcode a base64 blob and the node id and secret keep a single definition.

**Response:** `200 OK`

```json
{ "bearer": "nsk_e2e_AZCouKDAegqKCqCgoKCgowABAgMEBQYHCAkKCwwNDg-AkaKzxNXm9_jp2su8rZ6P" }
```

Go callers reach the same value through `(*Server).BearerEnvelope()`. In-process tests that mean to exercise handlers rather than the gate serve the mock behind a shim that stamps this header when a request arrives without one.

### `GET /test/tls-ca`

Returns the CA certificate that signed the leaf of the [TLS listeners](#tls-listener-local-endpoints), so a test script can write it to the file a client names in `tls_ca_file` instead of skipping verification. Like every `/test/` route it needs no credential: a script fetches the CA before its node has registered.

**Response:** `200 OK` with `Content-Type: application/x-pem-file` and the CA certificate as one PEM `CERTIFICATE` block.

The binary generates a new CA at every start, so a script fetches it from the running mock rather than keeping a copy. Go callers set the PEM through `(*Server).SetTLSCA(caPEM)`; the binary passes the one `GenerateCATLSConfig()` returned.

**Error:** Returns `404` when no CA was set. The binary always sets one; an in-process server answers `404` until a test calls `SetTLSCA`.

### `GET /test/proxy`

Returns what the CONNECT proxies of `-proxy-addr` and `-proxy-tls-addr`, and the [uplink stand-ins](#put-test-uplink-standins-name), have answered since the mock started, so a test script can prove that a client came through a proxy or did not. Like every `/test/` route it needs no credential.

**Response:** `200 OK`

```json
{
  "plain": { "tunnels": 0, "refused_auth": 1, "refused_target": 0, "other_requests": 0, "targets": null },
  "tls": { "tunnels": 2, "refused_auth": 0, "refused_target": 0, "other_requests": 0, "targets": ["mock-api:8444"] },
  "uplink_standins": {
    "a": { "tunnels": 3, "refused_auth": 0, "refused_target": 0, "other_requests": 0, "targets": ["mock-api:8444"] }
  }
}
```

| Member | Counts |
|--------|--------|
| `tunnels` | CONNECTs answered `200` |
| `refused_auth` | CONNECTs without the credentials, answered `407` with `Proxy-Authenticate: Basic realm="plexd-test"` |
| `refused_target` | CONNECTs to another `host:port` than `-proxy-target`, answered `403` |
| `other_requests` | Requests other than CONNECT, answered `405` |
| `targets` | The distinct `host:port` of the CONNECTs answered `200`, sorted; `null` before the first |

A proxy that does not run reads as zero counts. `uplink_standins` holds every name a `PUT` started, with the counts of all its runs summed, also after a `DELETE`, and is `{}` before the first. A CONNECT whose upstream the proxy cannot connect to is answered `502` and counted nowhere. Each answer is counted before it is sent, so the counts include every answer a client has read.

Both proxies are `internal/proxytest` proxies. They connect every admitted tunnel to the `-api-tls-addr` listener over `127.0.0.1`, whatever host the CONNECT names. A script can therefore name a target that its own network does not resolve, which only a client that uses the proxy reaches. Without `-api-tls-addr`, either proxy address stops the binary with exit status 1, and so do credentials without a colon and an address that cannot be bound. The binary logs `proxy started` and `TLS proxy started` with the address each proxy got. Go callers hand the proxies to the server through `(*Server).SetProxies(plain, tls)`, with `nil` for one that does not run.

### `PUT /test/uplink-standins/{name}`

Starts the uplink stand-in `{name}`: a TLS CONNECT proxy, an `internal/proxytest` proxy like the two above, that stands in for an uplink Node's listener, so a suite can let a node reach the control plane through an uplink Node and take it away while plexd runs. It admits a CONNECT to `-proxy-target` alone and connects every admitted tunnel to the `-api-tls-addr` listener over `127.0.0.1`. Its certificate is self-signed over an ECDSA P-256 key the mock makes at the name's first `PUT` and keeps for its life, so a `PUT` after a `DELETE` serves the fingerprint a node pinned.

**Request body** (strict: an unknown member is refused):

```json
{
  "port": 8447,
  "access_key": { "name": "site-a", "secret": "..." },
  "announce": { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d5", "control_plane": "mock-api:8444" }
}
```

`port` is 1 to 65535, and the stand-in listens on it on every address. `access_key` is optional; with it the stand-in asks for `name` and `secret` as Basic credentials and answers `407` without them, as an uplink Node does for its access key. Both are required when `access_key` is present.

`announce` is optional; with it the stand-in also answers the mDNS queries for `_plexd-uplink._tcp` on the mock's links, as a serving uplink Node does, so a node can [discover](../networking/uplink-node.md#discovering-uplink-nodes) it. `node_id` is a UUID in any letter case, which the mock lowercases, and `control_plane` a `host:port` with a host and a port of 1 to 65535, the `cp` of the answers. Once the proxy listens, the mock starts a `dnssd.Responder` with the node id, the body's `port`, the stand-in's fingerprint, `control_plane`, and the mock's own unicast addresses that are neither loopback nor link-local, IPv4 before IPv6, each family ascending and each address once. A list of addresses that cannot be read logs Warn `uplink stand-in: interface addresses not read`, and the responder then answers nothing. A responder that cannot listen logs its Warn `uplink: mDNS responder cannot listen` in the mock's output, and the `PUT` still answers `200`.

**Response:** `200 OK` with the fingerprint a client pins, the SHA-256 of the leaf's SubjectPublicKeyInfo in standard base64:

```json
{ "fingerprint": "<44 characters>" }
```

**Errors:** `400 malformed_standin_request` for a body that is not one object of that shape, an `announce` whose `node_id` is not a UUID or whose `control_plane` is not such a `host:port` included; `409 standin_running` for a name that runs; `503 standins_unavailable` when the mock runs without `-api-tls-addr` or `-proxy-target`, or is shutting down; `500` when the port cannot be bound.

Every stand-in stops when the mock shuts down. Go callers enable the route with `(*Server).SetUplinkStandins(ctx, upstream, target)`: the stand-ins serve until `ctx` ends, and lead their tunnels to `upstream`; an empty `upstream` or `target` leaves them unavailable. The end of `ctx` stops a stand-in's proxy alone: one that announces answers mDNS queries until its `DELETE`. The package's tests replace the variables `newStandinResponder`, `standinAddresses` and `browseMDNS`, so no test sends mDNS on the host's links or reads its addresses.

### `DELETE /test/uplink-standins/{name}`

Stops the stand-in `{name}`: a stand-in that announces first stops answering mDNS queries, with `Announce(nil)`, so no answer names a port that no longer listens. Then it closes its listener and every open tunnel, and keeps its counts and its key for `GET /test/proxy` and a later `PUT`. **Response:** `204 No Content`. **Error:** `404 standin_not_running` for a name that does not run.

### `PUT /test/dnssd/{domain}`

Makes the [DNS stub](#dns-stub) publish uplink Nodes with DNS-SD under `{domain}`, in place of what it published there, so a suite can stand in for a site DNS that a node browses (see [Discovering Uplink Nodes](../networking/uplink-node.md#discovering-uplink-nodes)). Like every `/test/` route it needs no credential.

**Request body** (strict: an unknown member at any level, a value of the wrong JSON type and data after the object are refused):

```json
{
  "instances": [
    {
      "name": "d",
      "target": "standin-d",
      "address": "172.18.0.2",
      "port": 8450,
      "priority": 10,
      "weight": 0,
      "txt": ["id=0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d3", "fp=<44 characters>", "cp=mock-api:8444"]
    }
  ]
}
```

`instances` must be present and may be empty, which sets the domain with no instance. Each instance needs:

| Member | Rule |
|--------|------|
| `name` | The instance's label: 1 to 63 bytes without a dot |
| `target` | The SRV target's label, relative to the domain: 1 to 63 bytes without a dot |
| `address` | An IPv4 address, the `A` record at the target |
| `port` | 1 to 65535 |
| `priority`, `weight` | 0 to 65535 |
| `txt` | The TXT record's strings, each at most 255 bytes; optional |

`{domain}` is a DNS name of at most 253 bytes whose labels are 1 to 63 bytes, without a trailing dot. The body is read up to 1 MiB.

**Response:** `204 No Content`.

**Errors:** `400 malformed_dnssd_request` for a body or a domain that breaks these rules, which leaves the stub as it was; `503 dns_stub_unavailable` when the mock runs without `-dns-addr`, answered before the body is read.

### `DELETE /test/dnssd/{domain}`

Makes the DNS stub stop publishing under `{domain}`, compared in any letter case. **Response:** `204 No Content`. **Errors:** `404 dnssd_domain_not_set` for a domain that is not set; `503 dns_stub_unavailable` without `-dns-addr`.

### `GET /test/dnssd`

Returns how many `PTR`, `SRV` and `TXT` queries, over UDP and TCP, asked the DNS stub for a name in a set DNS-SD domain since the mock started, so a suite can prove a node browsed the site DNS.

**Response:** `200 OK`, with every key present:

```json
{ "queries": { "PTR": 3, "SRV": 2, "TXT": 2 } }
```

**Error:** `503 dns_stub_unavailable` without `-dns-addr`.

### `GET /test/mdns-browse`

Browses the mock's links for uplink Nodes with mDNS, as a node does, so a suite can prove what an uplink Node answers on its link. The browse is that of `(*dnssd.Discoverer).BrowseMDNS` without a mesh interface: it reads answers for 1 s, bounded by 2 s for the whole browse or by the end of the request. Like every `/test/` route it needs no credential.

**Response:** `200 OK` with the records found, in the order the browse returned them, and `[]` when it found none:

```json
[
  {
    "source": "mdns",
    "instance": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d5._plexd-uplink._tcp.local",
    "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d5",
    "addresses": ["172.18.0.2"],
    "port": 8452,
    "priority": 100,
    "weight": 0,
    "fingerprint": "<44 characters>",
    "control_plane": "mock-api:8444"
  }
]
```

`fingerprint` is in padded standard base64, the form a node pins, and `control_plane` is empty for a record without `cp`.

A method other than the ones above on `/test/dnssd/{domain}`, `/test/dnssd` and `/test/mdns-browse` answers `405`.

### `POST /test/configure-ntp`

Sets how the [NTP stub](#ntp-stub) answers every query from now on, so a suite can tell the time a node took from the stub from the time of the host they share, and can make the stub fall silent. Like every `/test/` route it needs no credential.

**Request body** (strict: an unknown member, a value of the wrong JSON type, a number with a fraction and data after the object are refused):

```json
{ "offset_seconds": 3600, "drop": false, "leap": 0, "stratum": 1 }
```

| Member | Default | Rule |
|--------|---------|------|
| `offset_seconds` | `0` | How far the time the stub gives is ahead of the clock of the mock's host, in whole seconds, at most 1073741824 (34 years) in either direction |
| `drop` | `false` | `true` leaves every query without a reply |
| `leap` | `0` | The leap indicator, 0 to 3. A server without the time sends 3 |
| `stratum` | `1` | The stratum, 0 to 16. A reply of stratum 0 is a kiss code and no time |

Every member is optional, and one `POST` sets the whole answer: a member left out takes its default. `{}` gives the true time again, so a suite sends the offset with every `POST`, also with the one that ends a drop.

**Response:** `204 No Content`.

**Errors:** `503 ntp_stub_unavailable` when the mock runs without `-ntp-addr`, answered before the body is read; `400 malformed_ntp_request` for a body that breaks these rules, `null` included, which leaves the answer as it was. Both are `application/problem+json`. Any other method answers `405`.

The request body is captured and retrievable via `GET /test/last-request/configure_ntp`.

### `GET /test/ntp`

Returns how many queries the NTP stub got since the mock started, those it dropped included, so a suite can prove that a node answers its clients itself and asks its servers on its own schedule.

**Response:** `200 OK`:

```json
{ "queries": 3 }
```

**Error:** `503 ntp_stub_unavailable` without `-ntp-addr`. Any other method answers `405`.

## Endpoints

### `GET /v1/health`

Unauthenticated readiness probe (a readiness probe carries no credentials). Answers the control-plane `HealthStatus` shape — an overall status plus a list of named component checks — so the harness has a stable, contract-faithful liveness endpoint. The e2e suites poll this endpoint to gate on mock-api readiness.

**Response:** `200 OK`

```json
{
  "status": "ok",
  "checks": [
    { "name": "mock", "status": "ok", "detail": "" }
  ]
}
```

**Content-Type:** `application/json`

**Error:** Returns `405` if the HTTP method is not `GET`.

### `POST /v1/register`

Enforces the full `POST /v1/register` contract (issue #18). Success is `201
Created`; every denial is an RFC 9457 `application/problem+json` body mirroring
the platform taxonomy. The bootstrap token's nonce is recorded (the token
"consumed") only on the `201` branch — never on an error branch.

**Validation order.** The handler checks in this sequence, returning at the
first failure:

1. **Body decode** → `400` (no `code`) if the body is not valid JSON.
2. **Invariants** → `422` (no `code`): empty `bootstrap_token`, `nonce`, or `resource_handle`; a `project_id` that is empty, the zero UUID, or not a UUID; any field longer than 4096 characters.
3. **Public key** → `400` `public_key_invalid` if `public_key` fails `^[A-Za-z0-9+/]{43}=$` or decodes to the all-zero key.
4. **Bootstrap token** → `403`: malformed token (fails `^psb_[a-z]+_[a-z2-7]+_(node|bridge)_[a-z2-7]{20,}$`) has no `code`; a `bridge`-kind token yields `kind_mismatch`; a trailing random segment containing `consumed`, `expired`, or `revoked` yields `token_consumed`, `token_expired`, or `token_revoked`.
5. **Armed token rate limit** → `429` `token_rate_limited` with a `Retry-After` header while [`POST /test/configure-register`](#post-test-configure-register) has armed it, as the control plane refuses a redemption over the rate limit of the token's BootstrapToken policy. Each such answer spends one armed refusal and increments `registration_rate_limited_count`; no nonce is recorded, so the same request succeeds once the armed refusals are spent.
6. **Project match** → `403` `project_mismatch` if `project_id` is not the mock project UUID.
7. **Nonce replay** → `403` `nonce_collision` if `(project_id, nonce)` was already recorded on a prior `201`.
8. **Resource resolution** → `404` `resource_not_found` for the reserved handle `unknown-resource`.
9. **Allocator / server triggers** → magic resource handles (below).
10. **Success** → `201` with the fixture below; the nonce is recorded.

**Magic triggers.** Reserved inputs force specific branches:

| Trigger | Where | Result |
|---------|-------|--------|
| `project_id` = `0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0` | request | Accepted project; any other UUID → `403` `project_mismatch` |
| bridge-kind token (`psb_..._bridge_...`) | `bootstrap_token` | `403` `kind_mismatch` |
| `consumed` / `expired` / `revoked` in the trailing random segment | `bootstrap_token` | `403` `token_consumed` / `token_expired` / `token_revoked` |
| `unknown-resource` | `resource_handle` | `404` `resource_not_found` |
| `exhausted-pool` | `resource_handle` | `503` `pool_exhausted` |
| `exhausted-subrange` | `resource_handle` | `503` `subrange_exhausted` |
| `contended-allocator` | `resource_handle` | `503` `allocator_contention` |
| `boom-internal` | `resource_handle` | `500` (no `code`) |

**Problem format.** Error bodies are `application/problem+json`:

```json
{
  "type": "https://api.plexsphere.com/problems/token_expired",
  "title": "Forbidden",
  "status": 403,
  "detail": "bootstrap_token expired",
  "instance": "/v1/register",
  "code": "token_expired"
}
```

`type` is `https://api.plexsphere.com/problems/<code>` when a `code` is present,
otherwise `about:blank` (and the `code` member is omitted); `title` is the HTTP
status text; `instance` is always `/v1/register`.

**Response:** `201 Created`

```json
{
  "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3",
  "mesh_ip": "10.99.0.1",
  "signing_public_key": "<base64 Ed25519 public key, generated per server start>",
  "signing_key_id": "did:web:plexsphere.com#key-e2e",
  "nsk": "AAECAwQFBgcICQoLDA0OD4CRorPE1eb3+Onay7ytno8=",
  "peer_snapshot": [
    {
      "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
      "mesh_ip": "10.99.0.2",
      "public_key": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
      "fallback_endpoint": "203.0.113.1:51820"
    },
    {
      "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2",
      "mesh_ip": "10.99.0.3",
      "public_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    }
  ],
  "domain_mesh_cidr": "10.99.0.0/24",
  "pull_signed": true
}
```

The `peer_snapshot` uses the narrow `RegisterPeer` shape (no `psk`,
`allowed_ips`, or `endpoint`); the second entry omits `fallback_endpoint`.

`nsk` is the mock NodeSecretKey in the standard-padded base64 form the
register contract specifies (44 characters). plexd decodes it back into the
32-byte AES-256-GCM key it uses to open secret envelopes.

`signing_key_id` and `signing_public_key` are the mock's current signing key:
`did:web:plexsphere.com#key-e2e` and the public half of an Ed25519 key pair
generated per server start, until `POST /test/rotate-signing-key` replaces
them. A registration after a rotation answers with the new key, and every state
pull carries the same key in its `signing_key` block.

`mesh_ip` is the node's current mesh address, a value the mock owns:
`10.99.0.1` until [`POST /test/readdress`](#post-test-readdress) moves the
node inside `domain_mesh_cidr`, `10.99.0.0/24`. A registration after a move
answers with the new address, and every state pull carries the same address in
`mesh_ip`.

`pull_signed` is always `true`: the mock signs every state pull (see
[the signed pull](#get-v1-nodes-id-state)), so plexd requires a valid
signature from its first pull on.

**Content-Type:** `application/json`

**Counter:** Increments `registration_count` on each call.

**Nonce store.** Consumed nonces are held in an in-memory map keyed by
`project_id + "|" + nonce`, recorded only on the `201` branch and forgotten when
the server restarts.

**Error:** Denials use `application/problem+json` as described above. Returns
`405` if the HTTP method is not `POST`.

### `POST /v1/nodes/{id}/heartbeat`

Enforces the v1 heartbeat contract: strict JSON decoding (unknown fields
rejected), a required `nat_summary` **object**, a bounded `features` list, a
`forwarding_blocked` list whose entries keep the contract's rules, a
`platform` and a `control_plane_path` that keep theirs, clock-skew tolerance,
and checksum/version shape. `heartbeat_count` increments
only when every check passes, so invalid requests are not counted. The success
response is the configurable `HeartbeatResponse` fixture (defaults to
`reconcile: true`, `rotate_keys: false`) with a fresh `accepted_at` stamped per
call.

**Validation order.** The handler returns at the first failure:

1. **Body decode** → `400` `malformed_heartbeat_request` if the body is unreadable or strict decoding fails.
2. **`nat_summary` object** → `400` `malformed_heartbeat_request` if `nat_summary` is absent, `null`, or not a JSON object. This is what proves the agent sends `{}` — not `null` — before NAT discovery has a result.
3. **Features** → `400` `invalid_features` if `features` holds more than 16 names, or a name that does not match `^[a-z][a-z0-9_]{0,31}$`. The `detail` states the rule and never names the refused name. The control plane checks the list at the same place, so a body that also fails the clock-skew check answers `invalid_features`.
4. **Forwarding blocked** → `400` `malformed_heartbeat_request` if `forwarding_blocked` holds more than 1,027 entries (`api.MaxForwardingBlocked`), or an entry breaks one of these rules, checked in this order:
   - `path` is one of `area_transit`, `bridge_access`, `user_access`, `site_to_site`;
   - `backend` is one of `nftables`, `iptables_legacy`;
   - `reason` is one of `policy_disabled`, `opening_disabled`, `legacy_backend`, `open_failed`;
   - `id` is set for `user_access` and `site_to_site`, and absent for `area_transit` and `bridge_access`;
   - `in` and `out` hold 1 to 15 bytes, as a Linux interface name does;
   - `table` and `chain` hold 1 to 255 bytes.

   The `detail` states the rule the first refused entry breaks and never names the refused value. A heartbeat without the member, as plexd sends while no path is blocked, passes this step.
5. **Platform** → `400` `invalid_platform` if `platform` breaks one of these rules, checked in this order:
   - `os`, then `arch`, matches `^[a-z0-9][a-z0-9_]{0,31}$`;
   - a `kernel` that is not empty holds 1 to 64 bytes (`api.MaxPlatformKernelBytes`) and is UTF-8 without a rune below U+0020 or U+007F;
   - a `distribution` that is not empty holds 1 to 128 bytes (`api.MaxPlatformDistributionBytes`) and keeps the same text rule.

   The `detail` names the member and the rule, such as `platform kernel must hold 1 to 64 bytes`, and never the refused value. A heartbeat without the member passes this step.
6. **Control-plane path** → `400` `invalid_control_plane_path` if `control_plane_path` breaks one of these rules, checked in this order:
   - `kind` matches `^[a-z][a-z0-9_]{0,31}$`, so a kind the contract does not name, such as `relay_tcp`, passes;
   - `uplink_node_id` is absent for every kind but `uplink`;
   - for `uplink`, `uplink_node_id` is present, a UUID of 36 characters, and not the mock's own Node id in any letter case.

   The `detail` names the member and the rule and never the refused value. A heartbeat without the member passes this step. The control plane checks `features`, `forwarding_blocked`, `platform` and `control_plane_path` in this order, so a body that breaks several answers the code of the first.
7. **Clock skew** → `400` `clock_skew` if `client_now` is more than 60s from server time in either direction.
8. **Binary checksum** → `400` `binary_checksum_empty` unless `binary_checksum` is a 64-char lowercase hex digest or the 44-char standard base64 of 32 bytes.
9. **Binary version** → `400` `binary_version_empty` if `binary_version` is empty.

**Declared features.** An accepted heartbeat replaces the set of features the
node declared with the names of its `features` list, sorted and without
duplicates. A heartbeat without the list, or with an empty one, declares none.
A refused heartbeat changes nothing, so the set of the last accepted heartbeat
stays. The set is stored before `heartbeat_count` rises, so a suite that waits
for the counter to move sees what that heartbeat declared. It lives in memory
and is empty when the mock starts. [`POST /test/readdress`](#post-test-readdress)
moves the node only while the set holds `mesh_readdress`. The body of the last
heartbeat, a refused one included, is retrievable via
`GET /test/last-request/heartbeat`. The mock keeps no other record of
`forwarding_blocked`, so a suite reads the member from that body.

**Response:** `200 OK`

```json
{
  "accepted_at": "2026-07-19T19:32:35Z",
  "reconcile": true,
  "rotate_keys": false
}
```

**Content-Type:** `application/json` (errors use `application/problem+json`).

**Counter:** Increments `heartbeat_count` only when every check passes.

**Error:** Denials use `application/problem+json` with the codes above. Returns `405` if the HTTP method is not `POST`.

### `POST /v1/keys/rotate`

Models the v1 key-rotation receipt contract (issue #21). The control plane
*arms* a pending rotation, the node submits its freshly staged public key, and
the mock answers a receipt — replaying the stored receipt on an idempotent
retry. `key_rotate_count` advances only on a completing rotation.

**Arming.** A rotation is armed from three sources, mirroring a control plane
that keeps signaling while a rotation is pending:

- `POST /test/configure-heartbeat` with `rotate_keys: true`;
- each served heartbeat response that carries `rotate_keys: true` re-arms;
- an injected `rotate_keys` SSE event (`POST /test/inject-event`).

A completing rotation disarms.

**Request body:** the node identifies itself through its NSK bearer credential,
so the body carries no node id.

```json
{ "new_public_key": "<44-char standard base64 X25519 public key>" }
```

**Response:** `200 OK`

```json
{
  "rotation_id": "e2e-rotation-0001",
  "kid": "did:web:plexsphere.com#psk-2026-04",
  "wrap_key_version": 1
}
```

`rotation_id` is `e2e-rotation-%04d`, `kid` is fixed, and `wrap_key_version`
equals the completion count.

**Served taxonomy.** The handler serves this subset:

| Status | Problem `code` | Trigger |
|--------|----------------|---------|
| `400 Bad Request` | `malformed_keys_rotate_request` | Body is unreadable or fails strict decoding |
| `413 Payload Too Large` | `keys_rotate_body_too_large` | Body exceeds 4 KiB |
| `422 Unprocessable Entity` | `keys_rotate_public_key_invalid` | `new_public_key` is not a non-zero 44-char standard base64 X25519 key |
| `422 Unprocessable Entity` | `keys_rotate_public_key_unchanged` | `new_public_key` matches the node's current key and no receipt is stored for it |
| `409 Conflict` | `keys_rotate_no_pending_rotation` | No rotation is armed |
| `200 OK` | — | Idempotent retry: replays the stored receipt without moving the counter |
| `200 OK` | — | Completion: mints and stores a fresh receipt, disarms, and increments `key_rotate_count` |

The mock deliberately does **not** model `404 keys_rotate_peer_not_found` or
`403` (ReBAC denial) — server states plexd cannot reach in e2e.

**Content-Type:** `application/json` (errors use `application/problem+json`).

**Counter:** Increments `key_rotate_count` only on a completing rotation.

### `PUT /v1/nodes/{id}/endpoint`

Enforces the v1 endpoint contract: a 4 KiB body cap, strict JSON decoding, a
closed `nat_type` enum, a closed `port_mapping` enum, clock-skew tolerance,
and a routable `ip:port`. `endpoint_count` increments only when every check
passes.

**Validation order.** The handler returns at the first failure:

1. **Body size** → `413` `endpoint_body_too_large` if the body exceeds 4 KiB.
2. **Body decode** → `400` `malformed_endpoint_request` if strict decoding fails.
3. **NAT type** → `400` `malformed_endpoint_request` if `nat_type` is outside `full_cone`, `restricted`, `port_restricted`, `symmetric`, `unknown`.
4. **Port mapping** → `400` `malformed_endpoint_request` if `port_mapping` is present, not `null`, and outside `preserved`, `translated`. The empty string is refused; `null` counts as an absent member, as on the control plane.
5. **Clock skew** → `400` `endpoint_clock_skew` if `reported_at` is more than 60s from server time in either direction.
6. **Routable endpoint** → `400` `endpoint_unparseable` if `endpoint` is not `ip:port` with a port in 1–65535 and a non-loopback, non-link-local, non-unspecified host.

**Request body:**

```json
{
  "endpoint": "203.0.113.7:51820",
  "nat_type": "full_cone",
  "port_mapping": "translated",
  "reported_at": "2026-07-19T19:32:35Z"
}
```

**Response:** `200 OK`

```json
{
  "accepted_at": "2026-07-19T19:32:35Z",
  "stale_after": "2026-07-19T19:37:35Z"
}
```

`stale_after` is `accepted_at` plus the configured TTL (default 5m, set via
`POST /test/configure-endpoint`). The response carries no peer endpoints.

**Content-Type:** `application/json` (errors use `application/problem+json`).

**Counter:** Increments `endpoint_count` only when every check passes.

**Error:** Denials use `application/problem+json` with the codes above. Returns `405` if the HTTP method is not `PUT`.

### `PUT /v1/nodes/{id}/endpoint-candidates`

Enforces the endpoint candidates contract: a 4 KiB body cap, strict JSON
decoding, the report's structural invariants, clock-skew tolerance, and a
dialable `host:port` per entry. The body is captured under
`endpoint-candidates` and decoded into mock-local pointer types, so a missing or
`null` member is told apart from a zero one. The bound of 8 entries is the
mock's own copy of the contract's, not `api.MaxEndpointCandidates`, so it checks
the contract rather than the agent's reading of it.
`endpoint_candidates_count` increments only when every check passes.

**Validation order.** The handler returns at the first failure:

1. **Body size** → `413` `endpoint_candidates_body_too_large` if the body exceeds 4 KiB.
2. **Body decode** → `400` `malformed_endpoint_candidates` if the body is not valid JSON or carries an unknown field.
3. **Report shape** → `400` `malformed_endpoint_candidates` if `candidates` is missing or `null`, `reported_at` is missing or zero, `candidates` holds more than 8 entries, or an entry repeats an earlier one exactly. The `detail` of a repeat names the entry: `candidates[<i>] repeats an earlier entry.`
4. **Clock skew** → `400` `endpoint_clock_skew` if `reported_at` is more than 60s from the mock's clock in either direction.
5. **Entries** → `400` `endpoint_candidate_unparseable` if an entry fails `netip.ParseAddrPort`, has port 0 or a zone, or its host, with an IPv4-mapped IPv6 address unmapped, is loopback, link-local unicast, link-local multicast, multicast or unspecified. The `detail` names the entry: `candidates[<i>] is not a host:port pair with a non-zero port, a routable address and no zone.`

**Request body:**

```json
{
  "candidates": ["10.0.0.5:51820", "[fd00:10::5]:51820"],
  "reported_at": "2026-10-21T10:15:30Z"
}
```

`"candidates": []` is a valid report that withdraws every earlier candidate.

**Response:** `200 OK`

```json
{
  "accepted_at": "2026-10-21T10:15:30Z",
  "stale_after": "2026-10-21T10:20:30Z"
}
```

`stale_after` is `accepted_at` plus the TTL `POST /test/configure-endpoint` sets
for the endpoint report (default 5m).

**Content-Type:** `application/json` (errors use `application/problem+json`).

**Counter:** Increments `endpoint_candidates_count` only when every check passes.

**Error:** Denials use `application/problem+json` with the codes above. A request without the bearer envelope is refused with `401` by the [authentication gate](#authentication). Returns `405` if the HTTP method is not `PUT`.

### `POST /v1/nodes/{id}/handshakes`

Enforces the v1 handshake report contract (`PostNodeHandshakes`): a 1 MiB body
cap, strict JSON decoding, the per-entry invariants, clock-skew tolerance, and a
sendable `host:port` per entry. The body is captured under `handshakes` and
decoded into mock-local pointer types, so a missing field is told apart from a
zero one. `handshake_report_count` increments only when every check passes.

**Validation order.** The handler returns at the first failure:

1. **Body size** → `413` `handshake_report_too_large` if the body exceeds 1 MiB.
2. **Body decode** → `400` `malformed_handshake_report` if the body is not valid JSON or carries an unknown field, or a member holds a value of another type, such as an `rtt_microseconds` of `"12"`. The `detail` starts with `request body is not a valid HandshakeReportRequest:` and names the decoder's error.
3. **Report shape** → `400` `malformed_handshake_report` if `observed_at` is missing or zero, `peers` is missing or `null`, `peers` holds more than 4096 entries, a `peer_node_id` is missing, does not match the UUID pattern or is all zeros, an age is missing, below 0 or above 2147483647, an entry carries an `rtt_microseconds` below 1 or above 2147483647, an entry's `shared_subnets` breaks a rule below, or a `peer_node_id` repeats. `rtt_microseconds` is optional, so an absent member and `null` pass, as the contract reads both as no measurement. The `detail` of an out-of-range value names the entry: `peers[<i>].rtt_microseconds is outside 1..2147483647.` `shared_subnets` is optional too: an absent member, `null` and `[]` pass, as the contract reads all three as none. A list is refused when it holds more than 256 entries (`peers[<i>].shared_subnets carries <n> entries, at most 256 are accepted.`), when an entry does not parse with `netip.ParsePrefix` or has host bits set (`peers[<i>].shared_subnets[<j>] is not a network prefix.`), and when an entry equals an earlier one of the same list (`peers[<i>].shared_subnets[<j>] repeats an earlier entry.`). The `detail` names the entry by its index and never repeats its value. The ceiling is the mock's own copy of the contract's 256, as the peer ceiling is. The mock compares no reported list with its state fixture, as the control plane compares none with its plan, so a subnet the fixture never named passes.
4. **Clock skew** → `400` `handshake_clock_skew` if `observed_at` is more than 60s from the mock's clock.
5. **Endpoints** → `400` `handshake_endpoint_unparseable` if an `endpoint` is missing, fails `netip.ParseAddrPort`, has port 0, an unspecified address or a zone. The `detail` names the entry: `peers[<i>].endpoint is not a host:port pair with a non-zero port, a specified address, and no zone.`

**Request body:**

```json
{
  "observed_at": "2026-10-21T10:15:30Z",
  "peers": [
    {
      "peer_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
      "last_handshake_age_seconds": 42,
      "endpoint": "198.51.100.7:51820",
      "rtt_microseconds": 23400,
      "shared_subnets": ["10.50.0.0/16"]
    }
  ]
}
```

**Response:** `200 OK`

```json
{
  "accepted_at": "2026-10-21T10:15:30Z",
  "recorded": 1,
  "ignored": 0
}
```

`recorded` counts the entries naming a fixture peer (`0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1`
or `0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2`), `ignored` every other entry. A report
with `"peers": []` is answered `recorded: 0, ignored: 0`, which is what phase
`4b` of the Docker e2e run expects: the fixture peers never complete a handshake
there. Phase `12e` reads reports that list fixture peer
`0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2`, for which the meshpeer container stands
in, first without `rtt_microseconds` and then with it, and in its step `(h1)`
with `shared_subnets` and again without; see the
[Docker e2e run](docker-e2e-test.md#phase-8-cont-network-policy-over-a-wireguard-peer).

**Content-Type:** `application/json` (errors use `application/problem+json`).

**Counter:** Increments `handshake_report_count` only when every check passes.

**Error:** Denials use `application/problem+json` with the codes above. Returns `405` if the HTTP method is not `POST`.

### `PUT /v1/nodes/{id}/policy-status`

Enforces the policy status report contract (`PutNodePolicyStatus`, the
"Policy status report" section of the control plane's
`docs/reference/api/plexd-agent-contract.md`): a 1 MiB body cap, strict JSON
decoding, and the rules of each member. The body is captured under
`policy-status` and decoded into mock-local pointer types, so a missing or
`null` member is told apart from a zero one: an optional member sent as `null`
reads as absent, a required one as missing. The bounds of 4096 revisions and
1024 reason bytes are the mock's own copies of the contract's. The handler
does not compare the path `id` with the node, as the endpoint candidates route
does not. `policy_status_count` increments only when every check passes.

**Validation order.** The handler returns at the first failure:

1. **Body size** → `413` `policy_status_body_too_large` if the body exceeds 1 MiB (1,048,576 bytes). A body of exactly 1 MiB is read to its end, so one byte more is refused and never arrives truncated.
2. **Body decode** → `400` `malformed_policy_status` if the body is empty, is not one JSON object (`null` included), carries a member of the wrong JSON type, an unknown member at any depth, or data after the report. A `policy_id` or `revision_id` that is not a UUID string fails the decode, as on the control plane, whose decoder reads the ids as UUIDs; the mock accepts the 8-4-4-4-12 form the pull serves. A counter that is fractional or above the int64 range fails it too.
3. **Member rules** → `400` `invalid_policy_status`, the `detail` naming the member, if:
   - `enforcement` is missing, `null`, or outside `enforcing`, `disabled` and `unavailable`;
   - `applied.fingerprint` is present and is not 32 bytes in standard base64 with padding;
   - `applied.revisions` or `rejected.revisions` is missing or `null`, holds more than 4096 pairs, holds a pair whose `policy_id` or `revision_id` is missing, `null` or the zero UUID, or is not strictly ascending by `policy_id`. A repeated `policy_id` is not ascending. The ids compare without regard to case, the order the control plane's decoded UUIDs take. The `detail` names the pair, for example `applied.revisions[1].policy_id is not above the one before it; revisions must be strictly ascending by policy_id.`;
   - `rejected.fingerprint` is missing, `null`, or not 32 bytes in standard base64 with padding;
   - `rejected.reason` is missing, `null`, empty, longer than 1024 bytes, not valid UTF-8, or carries a control character (U+0000 to U+001F, U+007F). The JSON decoder turns invalid UTF-8 into U+FFFD, here as on the control plane, so a reason that arrives over the wire is always valid UTF-8;
   - `drops.packets` or `drops.bytes` is missing, `null` or negative.

**Request body:**

```json
{
  "enforcement": "enforcing",
  "applied": {
    "fingerprint": "<44-char base64 SHA-256>",
    "revisions": [
      { "policy_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1", "revision_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1" }
    ]
  },
  "drops": { "packets": 5, "bytes": 500 }
}
```

`applied`, `rejected` and `drops` are optional. An `applied` without a
`fingerprint`, with `"revisions": []`, is the report of a node that applied a
pull with `policy: null`. A `rejected` carries `fingerprint`, `revisions` and
`reason`.

**Response:** `200 OK`

```json
{
  "accepted_at": "2026-11-13T10:15:30Z",
  "status": "applied"
}
```

`accepted_at` is the mock's clock in UTC. `status` is derived against the
policy block the [state fixture](#get-v1-nodes-id-state) serves at the moment of
the report, first match wins:

| Condition | `status` |
|-----------|----------|
| `enforcement` is not `enforcing` | `not_enforced` |
| `rejected` is present, the fixture serves a `policy` block, and `rejected.fingerprint` equals its `fingerprint` | `rejected` |
| `applied` is present and its `fingerprint` equals the served one, or `applied` carries no `fingerprint` and the fixture serves `policy: null` | `applied` |
| Otherwise | `pending` |

The mock compares the fingerprint strings the fixture holds and the report
carries. It never derives a fingerprint from the rules it serves. A report that
echoes the default fixture's block therefore reads `applied`, and the same
report reads `pending` once `POST /test/configure-state` serves another block.
The report is not stored: the mock keeps only the captured body.

**Content-Type:** `application/json` (errors use `application/problem+json`). Every answer of the handler, the `200` and each refusal above, carries `Cache-Control: no-store`, as the contract asks.

**Counter:** Increments `policy_status_count` only when every check passes.

**Error:** Denials use `application/problem+json` with the codes above. A request without the bearer envelope is refused with `401` by the [authentication gate](#authentication). Returns `405` if the HTTP method is not `PUT`.

### `PUT /v1/nodes/{id}/ingress-status`

Enforces the ingress status report contract (`PutNodeIngressStatus`, the
"Ingress status" section of the control plane's
`docs/reference/api/plexd-agent-contract.md` at plexsphere/plexsphere@8c76f19):
a 2 MiB body cap, strict JSON decoding, the two states, and the rules of
each rule entry, of each of its target entries, of its
`client_auth_enforced` and of each of its refusal entries. `handleIngressStatus`
captures the body under `ingress-status` up to the cap, so
`GET /test/last-request/ingress-status` returns the bytes of the last report
whole, also above the 1 MiB other routes capture. It decodes the body into a
mock-local struct whose `state` is a `*string`, so a missing or `null` state
is told apart from an empty one. The handler does not compare the path `id`
with the node, as the policy status route does not. `ingress_status_count`
increments only when every check passes.

**Validation order.** The handler returns at the first failure:

1. **Body size** → `413` `ingress_status_body_too_large` if the body exceeds 2 MiB (2,097,152 bytes), read through `http.MaxBytesReader`. A body that reaches 2 MiB is drained, so a body of exactly 2 MiB is told apart from a longer one.
2. **Body decode** → `400` `malformed_ingress_status` if the body is empty, is not one JSON object, carries an unknown member, or data after the report. The entries of `rules` stay undecoded here.
3. **State** → `400` `malformed_ingress_status` with the `detail` `state is missing` if `state` is missing or `null`, and with the `detail` `state is not one of enabled and opted_out` for any value but `enabled` and `opted_out`.
4. **Entries** → `400` `malformed_ingress_status` with the `detail` `rules carries more than 1024 entries`; then, for each entry in order, decoded on its own with unknown members refused into a struct of pointer members, with `client_auth_enforced` and `client_refusals` kept as raw JSON: `rules[i] is not a valid rule entry` for an entry that is no object, carries an unknown member or a member of the wrong JSON type (a `targets` that is no array included), and otherwise `rules[i]` followed by the first broken member rule, in the order `.id is not a rule id` (missing, or failing `api.ValidIngressRuleID`), `.listener is not one of listening and not_listening` (missing or another value), `.listener_reason is not a reason token`, `.certificate is not one of not_required, ready and not_ready`, `.certificate_reason is not a reason token`, `.dial is not one of none, succeeded and failed`, `.dial_reason is not a reason token` and `.dial_age_seconds is outside 0..2147483647`. Reasons are checked with `api.ValidIngressReason`. The entry's `targets` follow before the next entry: `rules[i].targets carries more than 8 entries`; then, for each target entry in order, decoded on its own in the same way, `rules[i].targets[j] is not a valid target entry` for a target entry that is no object, carries an unknown member or a member of the wrong JSON type, and otherwise `rules[i].targets[j]` followed by the first broken member rule, in the order `.node_id is not a Node id` (missing, or failing `api.ValidIngressTargetNodeID`), `.port is outside 1..65535` (missing or another value), `.dial is not one of none, succeeded and failed` (missing or another value), `.dial_reason is not a reason token` and `.dial_age_seconds is outside 0..2147483647`. A `null` target entry is a target entry without members. The entry's `client_auth_enforced` and `client_refusals` follow its target entries, still before the next entry. The mock reads both from their raw JSON, so a value of the wrong JSON type earns the member's own sentence: `rules[i].client_auth_enforced is not a boolean` for any value but `true`, `false` and `null`; `rules[i].client_refusals is not an array` for a value that is no array and not `null`; `rules[i].client_refusals carries more than 8 entries`; then, for each refusal entry in order, decoded on its own, `rules[i].client_refusals[j]` followed by the first broken rule: ` is not an object` for an entry that is no JSON object and not `null`; ` carries the unknown member <name>` for a member the contract does not define whose name is a token of the reason grammar, and ` carries a member IngressStatusReportRuleClientRefusal does not define` for any other unknown member, with names matched exactly and the first in sorted order named of several, as for a user access provider entry; then the sentence of a member of the wrong JSON type, the first in body order, before any value rule runs, as on the control plane, so `{"reason":"Expired","age_seconds":"1"}` earns the sentence of `age_seconds`; then `.reason is not a reason token` for a `reason` that is missing, `null`, no string or fails `api.ValidIngressReason`, and `.age_seconds is outside 0..2147483647` for an `age_seconds` that is missing, `null`, no integer (`1.5` and `"1"` included) or outside the range. A `null` refusal entry is a refusal entry without members, which earns the sentence of `reason`.
5. **Consistency** → `400` `invalid_ingress_status` with the `detail` `an opted-out bridge reports no rules`; then, for each entry, `rules[i].id repeats rules[j].id` (compared without case), and for the first broken row of the presence rules, in the order `listener_reason`, `certificate`, `certificate_reason`, `dial`, `dial_reason`, `dial_age_seconds`, `targets`, `rules[i] carries <member> while <facet> is <value>` or `rules[i] misses <member> while <facet> is <value>`. The `targets` row refuses target entries beside a `listener` of `not_listening` only, with `rules[i] carries targets while listener is not_listening`. Then, for each target entry of the entry in order, `rules[i].targets[j] repeats rules[i].targets[k]` for a `node_id` (compared without case) and `port` that an earlier target entry carries, and for the first broken row of the presence rules of a target, `dial_reason` exactly when `dial` is `failed` and `dial_age_seconds` exactly when it is `succeeded` or `failed`, `rules[i].targets[j] carries <member> while dial is <value>` or `rules[i].targets[j] misses <member> while dial is <value>`. Then the entry's client certificate members: `rules[i] carries client_auth_enforced while listener is not_listening` for a `client_auth_enforced` of `true` beside a `listener` of `not_listening`; `rules[i] carries client_refusals while client_auth_enforced is not true` for refusal entries beside a `client_auth_enforced` that is absent, `null` or `false`; and last, for each refusal entry in order, `rules[i].client_refusals[j] repeats rules[i].client_refusals[k]` for a `reason` that an earlier refusal entry of the rule carries. These rules of an entry run before those of the next entry.

A `rules` of `null` or `[]` is a report without entries, and an absent `targets`, a `null` and `[]` are a rule entry without target entries, which stands beside either `listener`. An absent `client_auth_enforced`, a `null` and `false` all say that the bridge does not enforce the rule's client certificates, which stands beside either `listener`, and an absent `client_refusals`, a `null` and `[]` are a rule entry without refusal entries, which stands beside any entry. The details are the control plane's sentences of `internal/transport/http/v1/ingressstatus/handler.go` at the same commit, except the ones for an entry that is no valid rule entry and a target entry that is no valid target entry, which the control plane splits by cause. The control plane judges the JSON type of `client_auth_enforced` and `client_refusals` while it decodes the entry, before its `id`, and checks the two members against `listener` and `client_auth_enforced` among its presence rows, before the rules of the target entries. The mock runs both checks after those of the target entries, so a body that breaks two rules can earn another detail from the mock. The mock accepts canonical ids only, for a rule `id` and a target `node_id` alike, which is narrower than the control plane's parser and wide enough for what plexd sends.

**Request body:**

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
        { "reason": "no_certificate", "age_seconds": 40 }
      ] },
    { "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f4", "listener": "not_listening", "listener_reason": "listen_failed" }
  ]
}
```

**Response:** `200 OK`

```json
{
  "accepted_at": "2026-11-16T10:15:30Z"
}
```

`accepted_at` is the mock's clock in UTC. The mock keeps no report and refuses
no ingress rule: the state fixture serves whatever block
`POST /test/configure-state` configured, whatever the node reported. It keeps
only the captured body.

**Content-Type:** `application/json` (errors use `application/problem+json`). Every answer of the handler, the `200` and each refusal above, carries `Cache-Control: no-store`, as the contract asks.

**Counter:** Increments `ingress_status_count` only when every check passes.

**Error:** Denials use `application/problem+json` with the codes above. A request without the bearer envelope is refused with `401` by the [authentication gate](#authentication). Returns `405` if the HTTP method is not `PUT`.

### `PUT /v1/nodes/{id}/user-access-status`

Enforces the user access status report contract (`PutNodeUserAccessStatus`,
the "User access status" section of the control plane's
`docs/reference/api/plexd-agent-contract.md` at plexsphere/plexsphere@4935e06):
a 64 KiB body cap, strict JSON decoding, the two states, and the rules of each
provider entry. `handleUserAccessStatus` captures the body under
`user-access-status` as it reads it, before the decode and the rules judge it,
so `GET /test/last-request/user-access-status` returns the bytes of the last
report, a refused one included; a body over the cap is not captured. It
decodes the report into a mock-local struct whose `state` is a `*string`, so a
missing or `null` state is told apart from an empty one. The handler does not
compare the path `id` with the node, as the ingress status route does not.
`user_access_status_count` increments only when every check passes.

**Validation order.** The handler returns at the first failure:

1. **Body size** → `413` `user_access_status_body_too_large` if the body exceeds 64 KiB (65,536 bytes), read through `http.MaxBytesReader`.
2. **Body decode** → `400` `malformed_user_access_status` with the fixed `detail` `request body is not a valid user access status report; it carries only state and providers` if the body is empty or not one JSON object, carries an unknown member of the report, data after the report, a `state` that is neither a JSON string nor `null`, or a `providers` that is not an array. A body of `null` decodes to a report without members, which step 3 refuses as `state is missing`. The entries of `providers` stay undecoded here.
3. **State** → `400` `malformed_user_access_status` with the `detail` `state is missing` if `state` is missing or `null`, and with the `detail` `state is not one of enabled and opted_out` for any other string than `enabled` and `opted_out`.
4. **Entries** → `400` `malformed_user_access_status` with the `detail` `providers carries more than 256 entries`; then, for each entry in order, decoded on its own into a struct of pointer members, `providers[i]` followed by the first broken rule: ` is not an object` for an entry that is no JSON object and not `null` (a `null` entry decodes to an entry without members and earns `.id is missing`); ` carries the unknown member <name>` for a member the contract does not define whose name is a token of the reason grammar, and ` carries a member UserAccessStatusReportProvider does not define` for any other unknown member; the member's sentence for a member of the wrong JSON type, and ` is not a valid provider entry` for any other entry the decoder refuses; then, in the order the contract lists the members, `.id is missing`, `.id is not a provider id` (failing `api.ValidIngressRuleID`), `.health is missing`, `.health is not one of up and down`, `.reason is not a reason token` (failing `api.ValidIngressReason`), `.public_key is not a WireGuard public key of 44 characters of standard base64` (44 characters of standard base64 that decode strictly to 32 bytes) and `.connected_devices is not between 0 and 1024`; and last the presence rules, `.reason is required while health is down`, `.public_key is set while health is down`, `.connected_devices is set while health is down` and `.reason is set while health is up`.
5. **Consistency** → `400` `invalid_user_access_status` with the `detail` `an opted-out bridge reports no providers`; then `providers[i].id repeats providers[j].id`, compared without case.

A `providers` of `null` or `[]` is a report without entries. A member of an entry sent as `null` reads as omitted. An `up` entry may omit `public_key` and `connected_devices`, since a vendor provider that is up sends neither. The details are the control plane's sentences, and none quotes an id, a reason or a key of the body. The mock accepts canonical ids only, which is narrower than the control plane's parser and wide enough for what plexd sends.

**Request body:**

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

**Response:** `200 OK`

```json
{
  "accepted_at": "2026-11-18T10:15:30Z"
}
```

`accepted_at` is the mock's clock in UTC. The mock keeps no report and refuses
no provider: the state fixture serves whatever block
`POST /test/configure-state` configured, whatever the node reported. It keeps
only the captured body.

**Content-Type:** `application/json` (errors use `application/problem+json`). Every answer of the handler, the `200` and each refusal above, carries `Cache-Control: no-store`, as the contract asks.

**Counter:** Increments `user_access_status_count` only when every check passes.

**Error:** Denials use `application/problem+json` with the codes above. A request without the bearer envelope is refused with `401` by the [authentication gate](#authentication). Returns `405` if the HTTP method is not `PUT`.

### `PUT /v1/nodes/{id}/site-to-site-status`

Enforces the site-to-site status report contract (`PutNodeSiteToSiteStatus`,
the "Site-to-site status" section of the control plane's
`docs/reference/api/plexd-agent-contract.md` at plexsphere/plexsphere@4935e06):
a 64 KiB body cap, strict JSON decoding, the two states, and the rules of each
tunnel entry. `handleSiteToSiteStatus` captures the body under
`site-to-site-status` as it reads it, before the decode and the rules judge it,
so `GET /test/last-request/site-to-site-status` returns the bytes of the last
report, a refused one included; a body over the cap is not captured. It
decodes the report into a mock-local struct whose `state` is a `*string`, so a
missing or `null` state is told apart from an empty one, and each entry into a
struct of pointer members, so an `established` of `false` is told apart from an
omitted one. The handler does not compare the path `id` with the node, as the
user access status route does not. `site_to_site_status_count` increments only
when every check passes.

**Validation order.** The handler returns at the first failure:

1. **Body size** → `413` `site_to_site_status_body_too_large` if the body exceeds 64 KiB (65,536 bytes), read through `http.MaxBytesReader`.
2. **Body decode** → `400` `malformed_site_to_site_status` with the fixed `detail` `request body is not a valid site-to-site status report; it carries only state and tunnels` if the body is empty or not one JSON object, carries an unknown member of the report, data after the report, a `state` that is neither a JSON string nor `null`, or a `tunnels` that is not an array. A body of `null` decodes to a report without members, which step 3 refuses as `state is missing`. The entries of `tunnels` stay undecoded here.
3. **State** → `400` `malformed_site_to_site_status` with the `detail` `state is missing` if `state` is missing or `null`, and with the `detail` `state is not one of enabled and opted_out` for any other string than `enabled` and `opted_out`.
4. **Entries** → `400` `malformed_site_to_site_status` with the `detail` `tunnels carries more than 256 entries`; then, for each entry in order, decoded on its own, `tunnels[i]` followed by the first broken rule: ` is not an object` for an entry that is no JSON object and not `null` (a `null` entry decodes to an entry without members and earns `.id is missing`); ` carries the unknown member <name>` for a member the contract does not define whose name is a token of the reason grammar, and ` carries a member SiteToSiteStatusReportTunnel does not define` for any other unknown member; the member's sentence for a member of the wrong JSON type, and ` is not a valid tunnel entry` for any other entry the decoder refuses; then, in the order the contract lists the members, `.id is missing`, `.id is not a tunnel id` (failing `api.ValidSiteToSiteTunnelID`), `.health is missing`, `.health is not one of up and down`, `.reason is not a reason token` (failing `api.ValidIngressReason`), `.established is not a boolean` and `.public_key is not a WireGuard public key of 44 characters of standard base64` (44 characters of standard base64 that decode strictly to 32 bytes); and last the presence rules, `.reason is required while health is down`, `.public_key is set while health is down`, `.established is set while health is down`, `.reason is set while health is up` and `.established is required while health is up`.
5. **Consistency** → `400` `invalid_site_to_site_status` with the `detail` `an opted-out bridge reports no tunnels`; then `tunnels[i].id repeats tunnels[j].id`, compared without case.

A `tunnels` of `null` or `[]` is a report without entries. A member of an entry sent as `null` reads as omitted. An `up` entry may omit `public_key`, since an `ipsec` or `openvpn` tunnel that is up sends none. The details are the control plane's sentences, and none quotes an id, a reason or a key of the body. The mock accepts canonical ids only, which is narrower than the control plane's parser and wide enough for what plexd sends.

**Request body:**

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

**Response:** `200 OK`

```json
{
  "accepted_at": "2026-11-18T10:15:30Z"
}
```

`accepted_at` is the mock's clock in UTC. The mock keeps no report and refuses
no tunnel: the state fixture serves whatever block `POST /test/configure-state`
configured, whatever the node reported. It keeps only the captured body.

**Content-Type:** `application/json` (errors use `application/problem+json`). Every answer of the handler, the `200` and each refusal above, carries `Cache-Control: no-store`, as the contract asks.

**Counter:** Increments `site_to_site_status_count` only when every check passes.

**Error:** Denials use `application/problem+json` with the codes above. A request without the bearer envelope is refused with `401` by the [authentication gate](#authentication). Returns `405` if the HTTP method is not `PUT`.

### `GET /v1/nodes/{id}/peers/{peer_node_id}/psk`

Serves the edge PSKs of the two fixture peers the way the control plane does:
each PSK is sealed under the mock NSK (`mockNSK`, the `nsk` that registration
returns) with the contract's additional authenticated data, and the envelope is
the raw response body. `edge_psk_count` increments only on a `200`.

**Answer order.** The handler returns at the first refusal:

1. `403` `node_id_mismatch` if `id` is not the registered node (`0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3`).
2. `404` `peer_not_found` if `peer_node_id` is not a fixture peer (`0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1` or `0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2`) or equals `id`.

**Response:** `200 OK`, a 60-byte `application/octet-stream` body
(`<12-byte nonce> || <32-byte PSK + 16-byte GCM tag>`, with a fresh random
nonce per response) and these headers:

| Header | Value |
|--------|-------|
| `X-Plexsphere-PSK-KID` | `mock-nsk-1` |
| `X-Plexsphere-PSK-Epoch` | the fixed epoch below, the same for every envelope |
| `Cache-Control` | `no-store` |

The PSK for a peer is the SHA-256 of `mock-edge-psk|<peer_node_id>`. The
envelope is sealed with this additional authenticated data:

```text
plexsphere/mesh/edge-psk/v1|0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3|<peer_node_id>|2026-01-01T00:00:00.000000000Z|2026-01-01T00:00:01.000000000Z
```

Everything after the peer node id is the epoch from the
`X-Plexsphere-PSK-Epoch` header, which itself contains a `|`. The epoch is
fixed, so a re-fetch is never older than the envelope already in force and
plexd's epoch floor never refuses one.

**Counter:** Increments `edge_psk_count` only on a `200`.

**Error:** Refusals use `application/problem+json` with the codes above. A request without the bearer envelope is refused with `401` by the [authentication gate](#authentication). Returns `405` if the HTTP method is not `GET`.

### `PUT /v1/nodes/{id}/uplink-status`

Enforces the uplink status report contract (`PutNodeUplinkStatus` and `tenancy.ParseUplinkReport` of the control plane, read at plexsphere `main` on 2026-12-05) in the control plane's order. `handleUplinkStatus` captures the body under `uplink-status` as it reads it, before the decode and the rules judge it, so `GET /test/last-request/uplink-status` returns the bytes of the last report, a refused one included; a body over the cap is not captured. It decodes into a mock-local struct that tells a missing member from one sent as `null`, as the control plane's does.

**Validation order.** The handler returns at the first failure:

1. **Node** → `403` `node_id_mismatch` if `id` is not the registered node (`0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3`).
2. **Body size** → `413` `uplink_status_body_too_large` if the body exceeds 4 KiB (4,096 bytes), read through `http.MaxBytesReader`.
3. **Body decode** → `400` `malformed_uplink_status` for an empty body, a body that is not one JSON object, an unknown member, data after the report, or a member of the wrong JSON type, such as a fractional `listen_port`.
4. **Members on their own** → `400` `malformed_uplink_status` for a missing or `null` `state` or one other than `running`, `stopped`, `bind_failed` and `not_consented`; any other member sent as `null`; a `listen_port` outside 1 to 65535; a `bound_seconds` outside 0 to 315360000; a `fingerprint` that is not 44 characters of padded standard base64 of 32 bytes; and an `addresses` entry that is not an IP literal.
5. **Members against the state** → `400` `invalid_uplink_status`: `running` requires `listen_port`, `bound_seconds`, `fingerprint` and `addresses`; `bind_failed` requires `listen_port` and allows nothing else; `stopped` and `not_consented` allow no member. A `running` report's `addresses` must hold 1 to 8 entries, none unspecified, loopback, multicast or link-local (an IPv4-mapped address judged by its IPv4 address), none with a zone, and none twice.

**Request body:**

```json
{
  "state": "running",
  "listen_port": 8443,
  "bound_seconds": 12,
  "fingerprint": "WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo=",
  "addresses": ["192.0.2.10", "2001:db8::10"]
}
```

**Response:** `200 OK` with `{"accepted_at": "<the mock's clock in UTC>"}`. The mock keeps no report: the state fixture serves whatever block `POST /test/configure-state` configured.

**Content-Type:** `application/json` (errors use `application/problem+json`). Every answer carries `Cache-Control: no-store`.

**Counter:** Increments `uplink_status_count` only when every check passes.

**Error:** A request without the bearer envelope is refused with `401` by the [authentication gate](#authentication). Returns `405` if the HTTP method is not `PUT`.

### `GET /v1/nodes/{id}/uplinks/{uplink_node_id}/access-keys/{key_id}`

Serves the uplink access keys [`POST /test/configure-uplink-keys`](#post-test-configure-uplink-keys) configured, the way the control plane does: the key's secret sealed under the mock NSK, the `nsk` that registration returns, with the contract's additional authenticated data, as the raw response body. `uplink_access_key_count` increments only on a `200`.

**Answer order.** The handler returns at the first refusal:

1. `403` `node_id_mismatch` if `id` is not the registered node.
2. `404` `uplink_access_key_not_found` if the pair of `uplink_node_id` and `key_id`, compared lowercase, was not configured.
3. `503` `uplink_access_key_unavailable` if the entry was configured with `unavailable: true`.

**Response:** `200 OK`, an `application/octet-stream` body of `<12-byte nonce> || <secret + 16-byte GCM tag>`, with a fresh random nonce per response, and the headers `X-Plexsphere-Uplink-Access-Key-Name` (the configured name) and `Cache-Control: no-store`. The envelope is sealed with this additional authenticated data:

```text
plexsphere/tenancy/uplink-access-key/v1|0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3|<uplink_node_id>|<key_id>
```

**Counter:** Increments `uplink_access_key_count` only on a `200`.

**Error:** Refusals use `application/problem+json` with the codes above. A request without the bearer envelope is refused with `401` by the [authentication gate](#authentication). Returns `405` if the HTTP method is not `GET`.

### `PUT /v1/nodes/{id}/agent-settings-status`

Enforces the agent settings report contract (`PutNodeAgentSettingsStatus` and `tenancy.NewAgentSettingsReport` of the control plane, read at plexsphere `b6d56881`) in the control plane's order. `handleAgentSettingsStatus` captures the body under `agent-settings-status` as it reads it, before the decode and the rules judge it, so `GET /test/last-request/agent-settings-status` returns the bytes of the last report, a refused one included; a body over the cap is not captured. It decodes into a mock-local struct with the members of `api.AgentSettingsStatusRequest` whose `accepts` and `settings` are pointers, as the control plane's decode target has them, so a required member that is missing or sent as `null` reads as missing. A `revision`, `value` or `detail` sent as `null` reads as left out, and so does an empty `detail`. plexd sends a report at every start, so every node of every suite reaches this route.

**Validation order.** The handler returns at the first failure:

1. **Node** → `403` `node_id_mismatch` if `id` is not the registered node (`0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3`).
2. **Body size** → `413` `agent_settings_status_body_too_large` if the body exceeds 16 KiB (16,384 bytes), read through `http.MaxBytesReader`.
3. **Body decode** → `400` `malformed_agent_settings_status` for an empty body, a body that is not one JSON object, an unknown member, in an entry too, data after the report, or a member of the wrong JSON type. The `detail` is one fixed sentence that names the members a report may carry.
4. **Members on their own** → `400` `malformed_agent_settings_status` for a missing or `null` `accepts` (`detail` `accepts is missing`) or `settings` (`settings is missing`), more than 8 entries (`settings holds more than 8 entries`), and an entry whose `key`, `source` or `state` is missing or outside its values (`settings[<i>].key is not one of ...`, and the same for `source` and `state`). The keys are `log_level`, `heartbeat_interval`, `reconcile_interval`, `proxy`, `uplink_choice`, `discovery_enabled`, `stun_servers` and `ntp_servers`; the sources `default`, `local` and `control_plane`; the states `not_delivered`, `applied`, `pending_restart`, `pinned`, `refused`, `invalid`, `failed` and `rolled_back`. A ninth entry is refused here, before a repeated key could be judged in step 5.
5. **Rules of the report** → `400` `invalid_agent_settings_status`, checked in this order: a `revision` that is not 64 lowercase hex characters; then, entry by entry, a key listed twice, `applied` from a source other than `control_plane`, `pinned` from a source other than `local`, `refused` while `accepts` is `true`, `applied` while `accepts` is `false`, a `detail` on a state other than `invalid`, `failed` and `rolled_back`, a `detail` longer than 256 bytes or holding a character below U+0020 or U+007F, any `value` on `proxy`, a `value` longer than 1024 bytes, and a `value` that does not parse for its key. A log level parses by name (`debug`, `info`, `warn` or `error`), an interval as a Go duration of whole, positive seconds such as `30s` or `1m0s`, `discovery_enabled` as `true` or `false`, `uplink_choice` as canonical UUIDs of either letter case joined by commas, `stun_servers` as STUN servers joined by commas, each one the control plane's `ParseAgentStunServer` returns unchanged (`must be host:port entries joined by commas`), and `ntp_servers` as NTP servers joined by commas, each one its `ParseAgentNtpServer` returns unchanged (`must be host names or IP addresses joined by commas`). The mock writes both rules itself rather than importing plexd's, so it checks plexd rather than itself. A STUN server is a lowercase name or a canonical IP address with a port from 1 to 65535 and no leading zero. An NTP server is a name or an address of the same form without a port and without brackets, or an IPv4 link-local address such as `169.254.169.123`. The number of NTP servers is not judged, as in the control plane. The `detail` is the member and the rule, such as `settings[0].source must be control_plane for applied`, and never the value.

**Request body:**

```json
{
  "revision": "e48bedaa4aaf14b2303424671c6ea2b675a3e5216a2069d804600930b9dd201e",
  "accepts": true,
  "settings": [
    {"key": "log_level", "source": "control_plane", "state": "applied", "value": "debug"},
    {"key": "proxy", "source": "control_plane", "state": "rolled_back", "detail": "no state pull succeeded within 30s"}
  ]
}
```

**Response:** `200 OK` with `{"accepted_at": "<the mock's clock in UTC>"}` and `Cache-Control: no-store`. The mock keeps no report: it derives no sync state, and the state fixture serves whatever `agent_settings` block `POST /test/configure-state` configured.

**Content-Type:** `application/json` (errors use `application/problem+json`).

**Counter:** Increments `agent_settings_status_count` only when every check passes.

**Error:** A request without the bearer envelope is refused with `401` by the [authentication gate](#authentication). Returns `405` if the HTTP method is not `PUT`.

### `PUT /v1/nodes/{id}/desktop-status`

Enforces the desktop status report contract (section "Desktop sessions" of the control plane's `plexd-agent-contract.md`, and `PutNodeDesktopStatus`, read at plexsphere `47ea9214`) in the control plane's order. `handleDesktopStatus` captures the body under `desktop-status` as it reads it, before the decode and the rules judge it, so `GET /test/last-request/desktop-status` returns the bytes of the last report, a refused one included; a body over the cap is not captured.

**Validation order.** The handler returns at the first failure:

1. **Node** → `403` `node_id_mismatch` if `id` is not the registered node (`0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3`).
2. **Body size** → `413` `desktop_status_body_too_large` if the body exceeds 4 KiB (4,096 bytes), read through `http.MaxBytesReader`.
3. **Body decode** → `400` `malformed_desktop_status_request` for an empty body, a body that is not one JSON object, a member of the wrong JSON type, a member other than `state` and `modes`, or data after the report.
4. **Rules of the report** → `400` `invalid_desktop_status` for a `state` other than `enabled` and `opted_out`, a mode other than `current_screen` and `new_desktop`, a mode listed twice, an `enabled` report without a mode, and an `opted_out` report with one. A missing or `null` `state` is refused here too, not in step 3 as in the sibling reports, and a `null` `modes` reads as no mode. The `detail` names the member and never repeats a value.

**Request body:**

```json
{ "state": "enabled", "modes": ["current_screen", "new_desktop"] }
```

**Response:** `200 OK` with `{"accepted_at": "<the mock's clock in UTC>"}`. The mock keeps no report and issues no session from one: a test configures the `desktop` entries of the [sessions block](#post-test-configure-state) itself, for a node that opted out too.

**Content-Type:** `application/json` (errors use `application/problem+json`). Every answer carries `Cache-Control: no-store`.

**Counter:** Increments `desktop_status_count` only when every check passes.

**Error:** A request without the bearer envelope is refused with `401` by the [authentication gate](#authentication). Returns `405` if the HTTP method is not `PUT`. The mock never answers the contract's `404 desktop_status_node_gone`, `500` and `501 desktop_status_not_provisioned`.

### `PUT /v1/nodes/{id}/desktop-relay-status`

Enforces the desktop relay status report contract (section "Desktop relay status" of the control plane's `plexd-agent-contract.md`, read at plexsphere `22ca4725e5`) in the control plane's order. A node in bridge mode sends the report, as [Desktop Relay Status Report](../bridge/desktop-relay.md#desktop-relay-status-report) describes. `handleDesktopRelayStatus` captures the body under `desktop-relay-status` as it reads it, before the decode and the rules judge it, so `GET /test/last-request/desktop-relay-status` returns the bytes of the last report, a refused one included; a body over the cap is not captured, and neither is the body of a request for another node.

**Validation order.** The handler returns at the first failure:

1. **Node** → `403` `node_id_mismatch` if `id` is not the registered node (`0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3`).
2. **Body size** → `413` `desktop_relay_status_body_too_large` if the body exceeds 4 KiB (4,096 bytes), read through `http.MaxBytesReader`. A body that fails to read for another reason is a `400` `malformed_desktop_relay_status_request` with the `detail` `invalid request body`.
3. **Body decode** → `400` `malformed_desktop_relay_status_request` for an empty or `null` body, a body that is not one JSON object, a member of the wrong JSON type, a member other than `state`, `udp_port` and `tls`, a member inside `tls` other than `host`, `port`, `state` and `reason`, or data after the report. A port decodes from a JSON integer literal alone: a string, a boolean, a fraction such as `3478.0` and an exponent such as `3e3` are refused here, while every integer decodes, one beyond the int64 range included, and is judged in step 4. The `detail` is one fixed sentence that names the members a report may carry. Every member is a pointer, so a member sent as `null` reads as left out.
4. **Rules of the report** → `400` `invalid_desktop_relay_status`, checked in this order: a missing `state`; on `opted_out`, a `udp_port`, then a `tls`; a `state` other than `serving`, `bind_failed` and `opted_out`; a missing `udp_port`; a `udp_port` outside 1 to 65535. A report with a `tls` member goes on with it: a missing `host`, `port` or `state`, in that order; a `host` that is no exact DNS host name; a `port` outside 1 to 65535; a `state` other than `serving`, `certificate_not_ready` and `bind_failed`; a `reason` beside another state than `certificate_not_ready`; and a `reason` that does not match `^[a-z][a-z0-9_]{0,62}$`. The host rule is the mock's own copy of the control plane's: once surrounding white space is trimmed, 1 to 253 bytes of dot-separated labels of 1 to 63 letters, digits and hyphens, none of which starts or ends with a hyphen. A wildcard, an empty label and a trailing dot are refused, while uppercase and a single label pass. The `detail` names the member and the rule, such as `udp_port must be absent while state is opted_out`, and never repeats a value.

**Request body:**

```json
{ "state": "serving", "udp_port": 3478, "tls": { "host": "relay.example.com", "port": 443, "state": "certificate_not_ready", "reason": "acme_not_issued" } }
```

**Response:** `200 OK` with `{"accepted_at": "<the mock's clock in UTC>"}`. The mock keeps no report, so no report changes the relay offer: the offer names the bridges [`POST /test/configure-desktop-relays`](#post-test-configure-desktop-relays) configured.

**Content-Type:** `application/json` (errors use `application/problem+json`). Every answer of the handler carries `Cache-Control: no-store`.

**Counter:** Increments `desktop_relay_status_count` only when every check passes.

**Error:** A request without the bearer envelope is refused with `401` by the [authentication gate](#authentication). Returns `405` if the HTTP method is not `PUT`. The mock never answers the contract's `404 desktop_relay_status_node_gone`, `500` and `501 desktop_relay_status_not_provisioned`.

### `GET /v1/nodes/{id}/sessions/{sid}/desktop-relays`

Serves the relay offer of a desktop session (section "The relay offer" of the control plane's `plexd-agent-contract.md`, read at plexsphere `22ca4725e5`): the bridges [`POST /test/configure-desktop-relays`](#post-test-configure-desktop-relays) configured, each with its TURN URLs, the username and a credential of its own. A node fetches the offer for an attach before it sends `ready`, as [Data Flow](../bridge/desktop-relay.md#data-flow) describes.

**Answer order.** The handler returns at the first refusal:

1. `403` `node_id_mismatch` if `id` is not the registered node.
2. The answer `POST /test/configure-desktop-relays` armed, with its status and code and the `detail` `POST /test/configure-desktop-relays armed this answer`. The fetch spends one of the fetches the answer was armed for.
3. `400` `invalid_session_id` if `sid` is the zero UUID.
4. `404` `session_not_found` if no `desktop` session resolves for `sid`: an id never configured, and one of another kind.
5. `409` `session_already_revoked` if the desktop session drained out of the [sessions block](#post-test-configure-state) since it was configured, or its `expires_at` has passed.

**Response:** `200 OK` with one entry per configured bridge, in the order configured:

```json
{
  "relays": [
    {
      "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
      "urls": ["turn:203.0.113.50:3478?transport=udp"],
      "username": "1:<expires_at in Unix seconds>:<sid>:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3",
      "credential": "<44 characters of standard padded base64>"
    }
  ]
}
```

- `relays` is never `null`, and `[]` while no bridge is configured, the default.
- `node_id` and `urls` are the configured ones, every URL unchanged.
- `username` is `1:<expiry>:<session id>:<target node id>` with the session's `expires_at` in Unix seconds, the fraction dropped, `sid` as the path carries it and the mock's node as the target. Every entry of one offer carries the same username.
- `credential` is the standard padded base64 of the HMAC-SHA256 of the username under the relay key of that entry's bridge. The mock derives the key from its own NSK, the `nsk` that registration returns: HKDF-SHA256 with the NSK as input keying material, the 16 bytes of the bridge's node id as salt and the info `plexsphere-desktop-relay-v1`, 32 bytes long. The control plane derives it from the bridge node's NSK. The mock serves one node and holds one NSK, so a stand-in bridge derives its key from the same NSK, as the [desktop suite's stand-in bridge](desktop-e2e-test.md#the-stand-in-bridge) does.

`desktopRelayUsername`, `desktopRelayKey` and `desktopRelayCredential` are the mock's own copy of section "The relay credential" rather than the bridge's code, and `TestDesktopRelayCredential_AgentContractVector` pins them to the contract's example. A failed derivation, which the configure route's checks make unreachable, answers `500` `internal` with the fixed `detail` `the mock could not derive a relay credential`.

A session id that is no UUID is served like any other, because the desktop suite's earlier sessions carry such ids and the session routes take them; only the zero UUID is refused. A bridge refuses the username of such a session, so a suite that streams through a relay names its session by a canonical lowercase UUID. The mock never logs an offer: the credential is a bearer secret until the session expires.

**Content-Type:** `application/json` (errors use `application/problem+json`). Every answer of the handler carries `Cache-Control: no-store`.

**Counter:** Increments `desktop_relays_fetch_count` on every fetch the handler answers, its refusals and armed answers included, so a suite counts the requests a node made.

**Error:** Refusals use `application/problem+json` with the codes above. A request without the bearer envelope is refused with `401` by the [authentication gate](#authentication) and counts on no relay counter. Returns `405` if the HTTP method is not `GET`. Beside the unreachable `500` above, the mock answers the contract's `500 internal`, `501 desktop_relays_not_provisioned` and a `404` with another code only when a test armed one.

### `PUT /v1/nodes/{id}/time-server-status`

Enforces the time server status report contract (section "Time servers" of the control plane's `plexd-agent-contract.md`, read at plexsphere `b6d56881`) in the control plane's order. A node the pull marks as a time server sends the report, as [The Status Report](../networking/time-server.md#the-status-report) describes. `handleTimeServerStatus` captures the body under `time-server-status` as it reads it, before the decode and the state judge it, so `GET /test/last-request/time-server-status` returns the bytes of the last report, a refused one included; a body over the cap is not captured, and neither is the body of a request for another node. A suite that waits for a state reads the counter as well, which a refused report does not move.

**Validation order.** The handler returns at the first failure:

1. **Node** → `403` `node_id_mismatch` if `id` is not the registered node (`0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3`).
2. **Body size** → `413` `time_server_status_body_too_large` if the body exceeds 4 KiB (4,096 bytes), read through `http.MaxBytesReader`.
3. **Body decode** → `400` `malformed_time_server_status` for an empty body, a body that is not one JSON object, a member other than `state`, a `state` of the wrong JSON type, or data after the report. The `detail` is one fixed sentence that names the member a report may carry.
4. **State** → `400` `malformed_time_server_status` for a `state` other than `opted_out`, `no_ntp_servers`, `bind_failed`, `unsynchronised` and `serving`. A missing or `null` `state` and a `null` body are refused here too. The contract has one code for this step and the one before, so the `detail` tells them apart: here it names the five states.

**Request body:**

```json
{ "state": "serving" }
```

**Response:** `200 OK` with `{"accepted_at": "<the mock's clock in UTC>"}`. The mock keeps no report, and like the control plane it accepts the report of a node its pull does not mark: a report and the end of the mark can cross.

**Content-Type:** `application/json` (errors use `application/problem+json`). Every answer of the handler carries `Cache-Control: no-store`.

**Counter:** Increments `time_server_status_count` only when every check passes.

**Error:** A request without the bearer envelope is refused with `401` by the [authentication gate](#authentication). Returns `405` if the HTTP method is not `PUT`. The mock never answers the contract's `404 time_server_status_node_gone`, `500` and `501 time_server_status_not_provisioned`.

### `GET /v1/nodes/{id}/proxy-passwords/{password_id}`

Enforces the proxy password fetch contract (`GetNodeProxyPassword` of the control plane, read at plexsphere `c38275f0`) for the passwords [`POST /test/configure-proxy-passwords`](#post-test-configure-proxy-passwords) configured: the password sealed with AES-256-GCM under the mock NSK, the `nsk` that registration returns, with the contract's additional authenticated data, as the raw response body. The mock serves every configured id, whatever the state fixture's `agent_settings` block names. The control plane serves only the password of the proxy now effective for the node and answers every other id with the same `404`.

**Answer order.** The handler returns at the first refusal:

1. `403` `node_id_mismatch` if `id` is not the registered node.
2. `404` `proxy_password_not_found` if `password_id`, compared lowercase, was not configured.
3. `503` `proxy_password_unavailable` if the entry was configured with `unavailable: true`.

**Response:** `200 OK`, an `application/octet-stream` body of `<12-byte nonce> || <password + 16-byte GCM tag>`, 29 to 284 bytes, with a fresh random nonce per response and the header `Cache-Control: no-store`. The envelope is sealed with this additional authenticated data, where `<password_id>` is the lowercase id:

```text
plexsphere/tenancy/agent-proxy-password/v1|0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3|<password_id>
```

**Counter:** Increments `proxy_password_count` only on a `200`.

**Error:** Refusals use `application/problem+json` with the codes above. A request without the bearer envelope is refused with `401` by the [authentication gate](#authentication). Returns `405` if the HTTP method is not `GET`.

### `GET /v1/nodes/{id}/hooks/{name}/versions/{version}`

Serves the published hook versions that
[`POST /test/configure-hook-versions`](#post-test-configure-hook-versions)
configured, the way the control plane's fetch does: only while the state
fixture's `hooks` block lists the pair, with a `hook_version` envelope signed at
serve time. `hook_fetch_count` increments only on a `200`.

**Answer order.** The handler returns at the first refusal:

1. `403` `node_id_mismatch` if `id` is not the registered node (`0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3`).
2. `404` `hook_not_assigned` if `version` is not the plain decimal of a version, if no configured version matches the pair, or if the state fixture's `hooks` block does not list it. A `null` block lists nothing.
3. `503` `signing_unavailable` while the configured `fail_next` lasts. Each such answer spends one count, decremented with a compare-and-swap so that exactly N fetches fail under concurrent requests. A fetch refused earlier spends none.

**Response:** `200 OK`, the contract's `NodeHookVersion`:

```json
{
  "envelope": {
    "id": "<uuid fixed at configure time>",
    "type": "hook_version",
    "scope": "domain:<mock Domain id>",
    "key_id": "did:web:plexsphere.com#key-e2e",
    "issued_at": "<the instant the version was configured>",
    "payload": {
      "project_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0",
      "name": "e2e-rollout",
      "version": 1,
      "checksum": "<standard base64 SHA-256 of the configured script>",
      "description": "rolled out by the e2e suite",
      "timeout_seconds": 30,
      "sandbox_level": "none"
    },
    "signature": "<base64 Ed25519 signature>"
  },
  "script_base64": "<the script as served>"
}
```

The envelope's `id` and `issued_at` are fixed when the version is configured,
which stands for the moment the control plane publishes it, and every version of
one configure call shares that instant. The envelope is signed when served, with
the mock's current signing key, so a fetch after
[`POST /test/rotate-signing-key`](#post-test-rotate-signing-key) names the key the
next pull hands out, as the control plane signs a version again under the
Domain's active key. The payload's `project_id` is the mock Project, and an empty
configured `sandbox_level` is served as `none`, as the control plane stores an
absent level.

A configured `tamper` spoils one check plexd makes before it installs a version:

| `tamper` | Served |
|----------|--------|
| `""` | The version as configured. It passes `api.Ed25519Verifier.VerifySignature` under the mock's current key, and its script's SHA-256 equals the payload checksum |
| `script` | The script with one byte (a newline) appended, while the payload and the configure answer keep the checksum of the configured script |
| `signature` | The envelope with one bit of its signature flipped |

**Counter:** Increments `hook_fetch_count` only on a `200`.

**Error:** Refusals use `application/problem+json` with the codes above. A request without the bearer envelope is refused with `401` by the [authentication gate](#authentication). Returns `405` if the HTTP method is not `GET`.

### `GET /v1/nodes/{id}/state`

Returns the active `NodeStateSnapshot` fixture built by `newStateFixture`. By
default it is an enriched envelope containing two peers, a merged policy with three
rules, the `reachability` projection, all five bridge subtrees, four of them
populated and `desktop_relay` `null`, the `state`
and `reports` blocks (which mirror one another), and empty `executions`,
`sessions`, `secrets` and `shared_subnets` blocks.
It also carries a `dns` block that names the node and both peers, holds eight records, and carries a `forwarding` member with two empty lists.
Its `failure_detection` block carries the Domain's default failure-detection time, 15 s, and its `area` block is `null`.
The active fixture can be replaced at runtime via `POST /test/configure-state`.
The `signing_key` block is not read from the fixture: every response sets it to
the mock's current signing key, the key `POST /v1/register` hands out, whatever
the configured fixture holds. A pull after `POST /test/rotate-signing-key`
therefore hands the node the new key. The block's `key_changes` holds the key
change statements that lead to that key, oldest first: `[]` until a
[rotation](#post-test-rotate-signing-key) appends one. In the `unchained-key`
mode of [`POST /test/configure-pull-signature`](#post-test-configure-pull-signature)
the block names another key, with `key_changes` `[]`.
`mesh_ip` is not read from the fixture either: every response sets it to the
node's current mesh address, the one `POST /v1/register` hands out, and writes
the same address into the `dns.hosts` entry whose `node_id` is the registered
node, whatever the configured fixture holds. The served `dns` block is a copy,
so the configured fixture is never rewritten. A configured fixture without a
`dns` block still serves `"dns": null`, and one whose `hosts` hold no entry for
the node gets none added. A pull after
[`POST /test/readdress`](#post-test-readdress) therefore hands the node its new
address.

**Default fixture blocks:**

| Block | Default Value |
|-------|---------------|
| `mesh_ip` | the node's current mesh address (`10.99.0.1` until `POST /test/readdress`), set on every response rather than read from the fixture |
| `peers` | 2 mesh peers (node_id ascending), no `psk`/`allowed_ips`; `...a0b1` carries `fallback_endpoint`, one `endpoint_candidates` entry (`192.0.2.10:51820`) and `routed_subnets` `["10.50.0.0/16"]` but no direct `endpoint`, `...a0b2` only a direct `endpoint` |
| `reachability` | `{"state":"never_reported", ...}` — the mock accepts heartbeats but never evaluates them into a projection |
| `policy` | merged block: 3 allow rules without `action`, the second with `log: true` and the third IPv6, `fingerprint` from `policyFingerprint`, and one `revisions` pair (`policy_id` `0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1`, the block's `revision_id`) |
| `bridge.relay` | `enabled: true`, `listen_port` 51820, 1 assignment for peer `...a0b1` at its fallback `203.0.113.1` port 51820, and `relay_peers` `[]`. `GET /v1/nodes/{id}/state` serves a relay block that holds no relay peer, a configured one included, with `"relay_peers": []`, never `null` |
| `bridge.user_access` | `enabled: true`, 2 providers in the delivered shape: `field-team` (`...a0e1`), `wireguard` on port 51821 with the pool `10.98.0.0/24`, at most 64 devices, one device `alice-laptop` (`...a0d1`) at `10.98.0.2` and two `rules`, a logged one that lets that device reach `10.99.0.2/32` on tcp port 443 and one that lets every device send ICMP to `10.99.0.0/24`; and `tailnet` (`...a0e2`), `tailscale` with the Secret `ts-join` and an empty list of `rules`. No suite serves this block to a bridge: the systemd suite's bridge phases replace it |
| `bridge.ingress` | `enabled: true`, 1 rule, `web`: `protocol` `tcp`, port 443, `passthrough`, `sni_host` `web.e2e.internal`, target peer `...a0b1` at its mesh IP `10.99.0.2` port 8443. The rule carries `protocol` and `targets`, as the control plane sends them on every rule: its one target and the deprecated `target_node_id`, `target_address` and `target_port` name the same target. The Docker and Kubernetes suites run node mode and ignore it; the systemd suite's ingress phase serves a block of its own |
| `bridge.site_to_site` | `enabled: true`, 2 tunnels in the delivered shape: `branch-berlin` (`...a0e1`), `wireguard` on port 51830 to `vpn.branch.example.com:51820` for `10.20.0.0/16` with the Secret `branch-berlin-psk`; and `dc-east` (`...a0e2`), `ipsec` to `203.0.113.10:500` for `10.30.0.0/16` and `10.31.0.0/16` with the Secret `dc-east-ike`. No suite serves this block to a bridge: the systemd suite sets it to `null` before its node becomes one |
| `bridge.desktop_relay` | `null`, what a control plane serves for a bridge Resource without a desktop relay host: no relay over TLS is asked for, and the relay over UDP needs no block. `GET /v1/nodes/{id}/state` serves the member always, as `null` when the configured bridge block has none. `POST /test/configure-state` stores a block as configured, the contract's `{"host", "acme"}`, a `host` alone, or `null`. The systemd suite's phase 16 keeps the member of the live state when it serves its ingress block, and its phase 17 splices `{"host": "relay.ingress.e2e.test", "acme": …}` with Pebble's directory and later `null`. See [The Relay over TLS](../bridge/desktop-relay.md#the-relay-over-tls) |
| `state` / `reports` | `metadata` (2 entries), `data` (2 entries), `reports` (`[]`) |
| `executions` | `[]` — no dispatch queued; phases configure entries explicitly |
| `sessions` | `[]` — no session issued; phases configure entries explicitly |
| `secrets` | `[]` (no inventory; phases configure entries explicitly) |
| `hooks` | `null`, which keeps every hook a rollout installed and lets the [hook version fetch](#get-v1-nodes-id-hooks-name-versions-version) serve nothing; phases configure entries explicitly |
| `signing_key` | the mock's current signing key (`key_id` `did:web:plexsphere.com#key-e2e` until `POST /test/rotate-signing-key`) and its `key_changes`, `[]` until a rotation with a statement, set on every response rather than read from the fixture |
| `dns` | `search_domain` `app.e2e.internal`; `zones` `app.e2e.internal` and `e2e.internal`; `hosts` `node-1.app.e2e.internal` (the registered node, at its current mesh address, `10.99.0.1` until `POST /test/readdress`), `peer-1.app.e2e.internal` (`...a0b1`, `10.99.0.2`) and `peer-2.app.e2e.internal` (`...a0b2`, `10.99.0.3`), ordered by `fqdn`; `records` `_db._tcp.app.e2e.internal` `SRV` (priority 0, weight 5, port 5432, target `db.e2e.internal`), `alias.app.e2e.internal` `CNAME` (`peer-2.app.e2e.internal`), `db.e2e.internal` `A` (`192.0.2.10`), `A` (`192.0.2.11`) and `AAAA` (`2001:db8::10`), `e2e.internal` `MX` (priority 10, `mail.example.com`) and `TXT` (`v=e2e`, `owner=plexd`), and `ext.e2e.internal` `CNAME` (`ext.example.com`), ordered by `fqdn`, then `type`; `reverse_zones` `0.99.10.in-addr.arpa`; `forwarding` with `forward_zones` `[]` and `catch_all` `[]` |
| `failure_detection` | `{"detect_after_seconds": 15}`, what the control plane serves for a Domain that never set the value, so every suite runs the timing production runs: the node probes its relayed peers on every pass, 1 s apart, and dials the next relay of a silent peer's set 14 to 15 s after its last packet. See [Failure detection time](../networking/wireguard.md#failure-detection-time) |
| `shared_subnets` | `[]`: the fixture has no shared subnet. `GET /v1/nodes/{id}/state` serves a nil list as `[]`, never `null`, as the contract never sends `null` for the block. The Docker suite's phase `12e` splices an entry in its step `(h1)`. See [Shared subnets](../networking/wireguard.md#shared-subnets) |
| `area` | `null`, what the control plane serves a node in a Domain without Areas, or one that does not declare `area_routes`: the Areas do not shape the node. A block `POST /test/configure-state` stores is served as configured, and a block with a member `api.NodeStateArea` does not know is refused with `400`. The Docker suite's phase `12i` and the systemd suite's Area section splice blocks of their own. See [Area routes](../networking/wireguard.md#area-routes) |
| `state_freshness` | `null`, what a control plane that does not say sends: the node keeps the limit it holds, and a node that never pulled a limit applies none. `POST /test/configure-state` with the member stores the block, which the next pull serves as configured, and answers `204`. A test removes a limit it set with `{}`, not with `null`, which keeps it. See [State freshness](../core/reconciliation.md#state-freshness) |
| `uplink` | `{"serve": null, "uplinks": []}`, what the control plane serves a node without the uplink role in an Area without uplink Nodes. `GET /v1/nodes/{id}/state` serves a fixture without the block so, and a configured block without `uplinks` with `"uplinks": []`. The systemd suite's phase 22 splices a `serve` member. See [Uplink Node](../networking/uplink-node.md) |
| `agent_settings` | `null`, what the control plane sends when it could not read the settings for the pull, and how a node reads a pull of a control plane that predates the block: the node keeps the settings it holds, so no suite changes behavior. `POST /test/configure-state` with the member stores the block raw, and the next pull serves it as configured. The systemd suite's phases 26 and 27 and the Kubernetes suite's [time server port](kubernetes-e2e-test.md#_12-time-server-port) phase configure blocks of their own. See [`PUT /v1/nodes/{id}/agent-settings-status`](#put-v1-nodes-id-agent-settings-status) |
| `plexd_release` | `null`, what a control plane that pins no release, or predates the block, sends: no version is pinned, and `service.upgrade` needs a `checksum` and downloads from `/releases`. `POST /test/configure-state` with the member stores the block, which the next pull serves as configured; the Docker suite's phase 19 pins `v9.9.7` at [`/downloads/plexd`](#get-downloads-plexd-asset) for its fourth and fifth dispatch and then sets `null` again |
| `time_server` | `{"serve": false}`, what the control plane serves a node it does not mark as a time server. The fixture holds no member, and `GET /v1/nodes/{id}/state` serves one that is missing so, because the control plane never leaves it out. `POST /test/configure-state` with the member stores it raw, and the next pull serves it as configured, `null` and a value plexd cannot decode included. The systemd suite's phase 27 marks the node and ends the mark with `{"serve": false}`, not with `null`, which keeps it. See [`PUT /v1/nodes/{id}/time-server-status`](#put-v1-nodes-id-time-server-status) |

The `dns` block names the node at its current mesh address, the one
`POST /v1/register` assigns it and `mesh_ip` carries, and each peer at the mesh
IP of its `peers` entry, so every name a suite resolves
points at an address of the agent's mesh. `app.e2e.internal` is the node's
Project zone and `e2e.internal` its Domain's default domain above it, so the
agent registers `app.e2e.internal` as its search domain and routes
`~e2e.internal`, which covers it, and `~0.99.10.in-addr.arpa`, which covers the
Domain's `10.99.0.0/24` and nothing wider. The records hold one of each type:
two `A` records and an `AAAA` at one name, an `SRV` and an `MX` whose targets
are that name and a name outside the mesh, a `TXT` of two strings, a CNAME to a
peer and one to a name outside the mesh. Their addresses come from the
documentation ranges, so nothing answers them. The `forwarding` member holds two
empty lists, as the control plane serves it for a Domain and a Project without a
forwarding setting, so the agent forwards nothing until a suite configures a
forward zone or a catch-all, for example one whose resolver is the mock's own
[DNS stub](#dns-stub). See [Mesh DNS](../networking/mesh-dns.md) and
[Forwarding](../networking/mesh-dns.md#forwarding).

The two peers give the agent's dial order both shapes. Peer `...a0b1`'s order is
its candidate `192.0.2.10:51820`, then its fallback `203.0.113.1:51820`. No node
holds its key, so no handshake ever completes, and on a device that came up the
agent's endpoint selection switches it from the first entry to the second once
the first times out. The [Docker e2e run](docker-e2e-test.md#phase-3-cont-endpoint-candidates-and-endpoint-selection)
asserts that switch.

The relay block's one assignment is peer `...a0b1`, whose `fallback_endpoint`
`203.0.113.1:51820` names the relay. Its `relay_peers` is `[]`, as the
contract serves it for a bridge whose Domain has no Areas. No Docker e2e phase
reads the block, because the Docker suite runs node mode only, and a node
outside bridge mode ignores it.

The user access block follows the example of the contract's "User access"
section in the shape the control plane delivers since
plexsphere/plexsphere#1108, with one `wireguard` and one `tailscale`
provider. Its pool, `10.98.0.0/24`, differs from the contract's
`10.99.0.0/24`, which is the fixture's mesh. The device's `public_key` is a
valid 44-character key. Both providers carry the `rules` of the contract's
example, with addresses of the fixture's mesh, as the control plane delivers
them since plexsphere/plexsphere#1174. See
[User Access Integration](../bridge/user-access-integration.md#the-bridge-user-access-block).

The site-to-site block holds the two tunnels of the example of the contract's
"Site-to-site tunnels" section, in the shape the control plane delivers since
plexsphere/plexsphere#1109: a `wireguard` tunnel to a branch office with a
preshared key and an `ipsec` tunnel to a data center. The Docker and Kubernetes
suites run node mode and ignore it, and the systemd suite's `configure_ingress`
sets `site_to_site` to `null` before its node becomes a bridge; its
site-to-site phase serves a block of its own. See
[Site-to-Site VPN](../bridge/site-to-site-vpn.md).

Peer `...a0b1` carries `routed_subnets` `["10.50.0.0/16"]`, so the node of
every suite routes that network through its mesh interface after its first
pull, and the [Docker e2e run](docker-e2e-test.md#phase-1-cont-the-fixture-s-peer-route)
asserts the route. No node answers in that network. See
[Routed subnets](../networking/wireguard.md#routed-subnets).

The policy block is in the allow-only format plexd reads: no rule carries
`action`, every rule is an allow, and plexd appends the default deny. The second
rule asks for logging, so plexd logs `policy rule allowed connection` with
`rule=1` for each TCP connection from `10.99.0.0/24` to port 443 it allows, one
the first rule allows as well included (see
[Connection logging](../networking/network-policy.md#connection-logging)). The
third rule names IPv6 prefixes. See
[Network Policy Enforcement](../networking/network-policy.md#buildfirewallrules).

The `fingerprint` is produced by the mock-internal `policyFingerprint` helper — a
44-char base64 SHA-256 over the compact-JSON encoding of the rules slice. This
canonicalization is mock-internal: plexd treats the fingerprint as an opaque
comparison key and never re-derives it from the rules.

The block merges one compiled row, so `revisions` names one pair: the policy id
`0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1` and the block's own `revision_id`, as the
contract has it for the first pair. plexd echoes the fingerprint and the pair in
its [policy status report](#put-v1-nodes-id-policy-status), which the mock then
answers `applied`.

**Response:** `200 OK`

```json
{
  "mesh_ip": "10.99.0.1",
  "peers": [
    {
      "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
      "mesh_ip": "10.99.0.2",
      "public_key": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
      "fallback_endpoint": "203.0.113.1:51820",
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
  "reachability": {"state": "never_reported", "changed_at": "2026-01-01T00:00:00Z"},
  "policy": {
    "revision_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1",
    "fingerprint": "<44-char base64 SHA-256>",
    "rules": [
      {
        "protocol": "any",
        "source_cidr": "10.99.0.0/24",
        "destination_cidr": "10.99.0.0/24"
      },
      {
        "protocol": "tcp",
        "source_cidr": "10.99.0.0/24",
        "destination_cidr": "0.0.0.0/0",
        "ports": {"from": 443, "to": 443},
        "log": true
      },
      {
        "protocol": "tcp",
        "source_cidr": "fd00:99::/64",
        "destination_cidr": "fd00:99::/64",
        "ports": {"from": 443, "to": 443}
      }
    ],
    "revisions": [
      {"policy_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1", "revision_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1"}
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
      "relay_peers": []
    },
    "user_access": {
      "enabled": true,
      "providers": [
        {
          "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1",
          "slug": "field-team",
          "kind": "wireguard",
          "listen_port": 51821,
          "address_pool": "10.98.0.0/24",
          "max_devices": 64,
          "devices": [
            {
              "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1",
              "slug": "alice-laptop",
              "public_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
              "address": "10.98.0.2"
            }
          ],
          "rules": [
            {
              "device_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1",
              "protocol": "tcp",
              "destination_cidr": "10.99.0.2/32",
              "ports": {"from": 443, "to": 443},
              "log": true
            },
            {
              "protocol": "icmp",
              "destination_cidr": "10.99.0.0/24"
            }
          ]
        },
        {
          "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2",
          "slug": "tailnet",
          "kind": "tailscale",
          "auth_secret_name": "ts-join",
          "rules": []
        }
      ]
    },
    "ingress": {
      "enabled": true,
      "rules": [
        {
          "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1",
          "slug": "web",
          "protocol": "tcp",
          "listen_port": 443,
          "mode": "passthrough",
          "sni_host": "web.e2e.internal",
          "targets": [
            {
              "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
              "address": "10.99.0.2",
              "port": 8443
            }
          ],
          "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
          "target_address": "10.99.0.2",
          "target_port": 8443
        }
      ]
    },
    "site_to_site": {
      "enabled": true,
      "tunnels": [
        {
          "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1",
          "slug": "branch-berlin",
          "kind": "wireguard",
          "remote_host": "vpn.branch.example.com",
          "remote_port": 51820,
          "allowed_subnets": ["10.20.0.0/16"],
          "listen_port": 51830,
          "remote_public_key": "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
          "auth_secret_name": "branch-berlin-psk"
        },
        {
          "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2",
          "slug": "dc-east",
          "kind": "ipsec",
          "remote_host": "203.0.113.10",
          "remote_port": 500,
          "allowed_subnets": ["10.30.0.0/16", "10.31.0.0/16"],
          "auth_secret_name": "dc-east-ike"
        }
      ]
    },
    "desktop_relay": null
  },
  "state": {
    "metadata": [
      {"key": "environment", "value": "e2e-test"},
      {"key": "region", "value": "mock-region-1"}
    ],
    "data": [
      {"key": "app/config", "value": "{\"log_level\":\"info\",\"max_conns\":100}"},
      {"key": "certs/ca", "value": "-----BEGIN CERTIFICATE-----\nmock-ca-cert\n-----END CERTIFICATE-----"}
    ],
    "reports": []
  },
  "reports": {
    "metadata": [
      {"key": "environment", "value": "e2e-test"},
      {"key": "region", "value": "mock-region-1"}
    ],
    "data": [
      {"key": "app/config", "value": "{\"log_level\":\"info\",\"max_conns\":100}"},
      {"key": "certs/ca", "value": "-----BEGIN CERTIFICATE-----\nmock-ca-cert\n-----END CERTIFICATE-----"}
    ],
    "reports": []
  },
  "executions": [],
  "sessions": [],
  "secrets": [],
  "signing_key": {"key_id": "did:web:plexsphere.com#key-e2e", "public_key": "<base64 Ed25519 public key, generated per server start>", "key_changes": []},
  "hooks": null,
  "dns": {
    "search_domain": "app.e2e.internal",
    "zones": ["app.e2e.internal", "e2e.internal"],
    "hosts": [
      {"node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3", "fqdn": "node-1.app.e2e.internal", "mesh_ip": "10.99.0.1"},
      {"node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", "fqdn": "peer-1.app.e2e.internal", "mesh_ip": "10.99.0.2"},
      {"node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", "fqdn": "peer-2.app.e2e.internal", "mesh_ip": "10.99.0.3"}
    ],
    "records": [
      {"fqdn": "_db._tcp.app.e2e.internal", "type": "SRV", "target": "db.e2e.internal", "priority": 0, "weight": 5, "port": 5432},
      {"fqdn": "alias.app.e2e.internal", "type": "CNAME", "target": "peer-2.app.e2e.internal"},
      {"fqdn": "db.e2e.internal", "type": "A", "address": "192.0.2.10"},
      {"fqdn": "db.e2e.internal", "type": "A", "address": "192.0.2.11"},
      {"fqdn": "db.e2e.internal", "type": "AAAA", "address": "2001:db8::10"},
      {"fqdn": "e2e.internal", "type": "MX", "target": "mail.example.com", "priority": 10},
      {"fqdn": "e2e.internal", "type": "TXT", "text": ["v=e2e", "owner=plexd"]},
      {"fqdn": "ext.e2e.internal", "type": "CNAME", "target": "ext.example.com"}
    ],
    "reverse_zones": ["0.99.10.in-addr.arpa"],
    "forwarding": {"forward_zones": [], "catch_all": []}
  },
  "failure_detection": {"detect_after_seconds": 15},
  "shared_subnets": [],
  "area": null,
  "state_freshness": null,
  "uplink": {"serve": null, "uplinks": []},
  "agent_settings": null,
  "plexd_release": null,
  "time_server": {"serve": false}
}
```

**Content-Type:** `application/json`

**Counter:** Increments `state_count` on each call, a call refused with
`invalid_pull_nonce` included. Increments `nonced_pull_count` on each call
that carries a valid `Plexsphere-Pull-Nonce`, and `signed_pull_count` on each
answer that carries a `Plexsphere-Pull-Signature` header. A suite's own read of
the snapshot sends no nonce, so only the node's pulls move `nonced_pull_count`.

**Signed pull:** the mock signs every pull as the "Signed pull" section of the
agent contract says, and [`POST /v1/register`](#post-v1-register) answers
`pull_signed: true`. The handler reads `Plexsphere-Pull-Nonce` before it
composes anything. A nonce given twice, or one that does not match
`^[A-Za-z0-9_-]{22,86}$` (the unpadded base64url of 16 to 64 bytes), answers
`400` `invalid_pull_nonce` as `application/problem+json`. An empty value counts
as absent. The mock encodes the body as `writeJSON` does, with the trailing
newline of a `json.Encoder`, and sends it with a `Plexsphere-Pull-Signature`
header: the standard base64 of the compact JSON of an envelope of type
`node_state`, signed with the key the body's `signing_key` names. Its payload is
an `api.NodeStatePullPayload`: `node_id` is the path's `{id}`, `nonce` is
present only when the request carried one, and `body_sha256` is the standard
base64 of the SHA-256 of the body bytes. The envelope's `id` is a fresh version
7 UUID, its `scope` the mock's Domain scope, its `key_id` the key's id, its
`issued_at` the current time, and its `signature` Ed25519 over
`api.SignedMessage`, as for an [injected event](#post-test-inject-event). A
pull without a nonce is signed as well, without `nonce`.
[`POST /test/configure-pull-signature`](#post-test-configure-pull-signature)
changes how the pull is answered.

**Executions projection:** the `executions` block is not served verbatim from the
fixture. Each request projects the configured entries through the live callback
state machine:

| Configured entry | Served as |
|------------------|-----------|
| `expires_at` not in the future (including a missing `expires_at`) | filtered out |
| execution has reached a terminal status | drained — filtered out from the moment it settles |
| execution is tracked non-terminally | served with the **live** status, not the configured one |
| execution is untracked | served verbatim |

The projection copies each entry and changes only its `status`, so a configured
`cancel_requested_at` is served as configured, and an entry configured without it
is served with no `cancel_requested_at` key. An entry that carries the field
while its execution is `pending` or `ack` (the status the mock tracks, or the
configured one when it tracks none) is recorded as `cancelled` when it is
configured (see the execution seeding of
[`POST /test/configure-state`](#post-test-configure-state)), so the projection
drains it.

The result is a freshly allocated slice, so the configured entries are never
rewritten in place, and it is never `nil` — the block always serializes as `[]`
rather than `null`.

**Sessions projection:** the `sessions` block is filtered the same way, but there
is no status projection — sessions have no callback state machine, so an entry is
either served or not:

| Configured entry | Served as |
|------------------|-----------|
| `expires_at` in the future | served verbatim, on **every** pull for as long as it stands |
| `expires_at` not in the future (including a missing `expires_at`) | filtered out |

The block is desired state, so redelivery is the point rather than a retry: an
entry stands until it is drained. Revocation is expressed by re-posting the
fixture *without* the entry — see `POST /test/configure-state` below. Like
`executions`, the result is a freshly allocated slice and never `nil`.

**Concurrency:** The active fixture is protected by `sync.RWMutex`. Reads never block other reads. A write via `POST /test/configure-state` blocks reads briefly during replacement. Readers always see a complete fixture (never a partial update).

### `GET /v1/nodes/{id}/events`

Server-Sent Events (SSE) endpoint for the signed event stream. There is **no** unsolicited initial event: the stream tails from now unless a `Last-Event-ID` cursor asks to replay buffered envelopes. The connection is held open with periodic keep-alive comments until the client disconnects or the stream is descoped.

**Cursor (`Last-Event-ID`):**

| Header value | Behavior |
|--------------|----------|
| absent or empty | Tail from now — no replay |
| non-negative integer `N` | Replay every buffered envelope with sequence `> N`, in order, then tail live |
| anything else (non-integer or negative) | `400 Bad Request`, `application/problem+json` with `code: invalid_cursor`, no stream opened |

**Descope:** When the events endpoint is descoped (see `POST /test/configure-events`), it answers `501 Not Implemented`, `application/problem+json` with `code: signed_event_bus_not_provisioned`, without opening a stream. The mode is re-checked under lock so a descope that races the request never leaves a stream open.

**Headers on the `200` stream:**

| Header | Value |
|--------|-------|
| `Content-Type` | `text/event-stream` |
| `Cache-Control` | `no-cache` |
| `Connection` | `keep-alive` |
| `X-Plexsphere-API-Version` | `v1` |

**Frame format:** each broadcast envelope is delivered as an SSE frame carrying its monotonic stream sequence in the `id:` line:

```
id: 1
event: node_state_updated
data: {"id":"evt-inject-001","type":"node_state_updated","scope":"domain:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1","key_id":"did:web:plexsphere.com#key-e2e","issued_at":"2026-01-01T00:00:00Z","payload":{"revision":42},"signature":"<base64-ed25519>"}
```

**Sequencing and ring buffer:** every broadcast is assigned the next stream sequence (the first is `1`) and recorded in a bounded replay ring (capacity 64; the oldest entry is dropped past that). Recording happens regardless of connected clients and regardless of descoped mode, so a later reconnect can replay from a cursor.

**Keep-alive:** Sends `: keep-alive` comment every 15 seconds (`KeepAliveInterval`).

**Fan-out:** Live clients are registered on the broadcast list. Events injected via `POST /test/inject-event` are delivered to all registered clients. Each client has a buffered channel (capacity 64); a client whose buffer is full has the event dropped silently to avoid blocking the broadcaster.

**Disconnect:** The server detects client disconnect via context cancellation (or a descope closing the stream's `done` channel), removes the client from the broadcast list, and cleans up the goroutine.

**Counter:** Increments `events_request_count` on every request, including descoped `501` and `400` cursor answers.

### `POST /v1/nodes/{id}/executions/{eid}`

The v1 execution status callback. The mock enforces the node-id guard, a 64 KiB
body cap, strict decoding to the five node-reportable statuses (`ack`, `started`,
`succeeded`, `failed`, `cancelled`), the 16 KiB inline-output ceiling, and the
execution state machine.

**Legal transitions** — the mock tracks each execution's current status (absent
means never dispatched) and admits only these advances:

| Current state | Legal next status |
|---------------|-------------------|
| _(never seen)_ | `ack` |
| `ack` | `started` |
| `started` | `succeeded`, `failed`, `cancelled`, or `started` (only when `declared_output_bytes > 0`) |
| terminal (`succeeded` / `failed` / `cancelled`) | none |

The roster is closed and mirrors the control plane: a terminal status is reachable
**only from `started`**, so `ack` → `failed` and `ack` → `cancelled` are refused
with `409 invalid_state_transition`. A node that will not run an action must
therefore walk to `started` before failing it. The `started` → `started`
self-repeat is the declaring callback that mints the output upload, which the node
can only send once the run has finished. A callback that declares an over-ceiling
output (`started` with
`declared_output_bytes > 0`) is answered with a one-time presigned PUT URL in
`output_upload_url`; a terminal callback carrying an `object_key` is verified
against the uploaded bytes (existence, receipt, and `sha256`).

Every accepted callback increments `execution_callback_count` and returns `200`
with the new status. Denials are RFC 9457 `application/problem+json` bodies:

| Status | Problem `code` | Meaning |
|---|---|---|
| `200 OK` | — | Callback accepted; body carries the new status (and `output_upload_url` on a declaring callback) |
| `400 Bad Request` | `malformed_execution_callback` | Unreadable/strict-decode failure, status outside the reportable set, non-base64 inline, or an `object_key`/`sha256` that does not match a received upload |
| `403 Forbidden` | `nsk_node_mismatch` | `{id}` does not match the mock node identity |
| `409 Conflict` | `execution_already_terminal` | Callback on an already-settled invocation |
| `409 Conflict` | `invalid_state_transition` | Any other illegal advance |
| `413 Payload Too Large` | `inline_output_too_large` | `output.inline` decodes to more than 16 KiB |

### `PUT /exec-output/{eid}`

The one-time presigned output upload minted by a declaring execution callback. The
`token` query parameter identifies the upload; its recorded object key
(`exec-output/{eid}`) must match the path, it must be unused, and the body must
fit within the declared size. On success the mock records the bytes (for the
terminal callback's `sha256` check), increments `execution_upload_count`, and
returns `200`.

| Status | Condition |
|---|---|
| `200 OK` | Bytes accepted |
| `404 Not Found` | No upload for this token, or the token's key does not match the path |
| `409 Conflict` | The upload URL has already been used |
| `413 Payload Too Large` | Body exceeds the declared size |

The `404` / `409` / `413` problem bodies carry no machine `code`.

### `POST /v1/nodes/{id}/sessions/{sid}`

The v1 session activity record. The mock enforces the node-id guard, a 16 KiB body
cap, strict decoding, and the one-of `ssh` / `k8s` / `tcp` / `desktop` contract:
exactly one member must be set, and that member must satisfy its per-kind rules:
`k8s.verb` non-empty, `tcp.phase` one of `session_started` / `session_active` /
`session_ended` with a valid `terminated_by` when set and, on `session_active`,
no `listener_endpoint`, a `desktop` row of the [table below](#desktop-rows), or
one of the two `ssh` shapes the control plane admits:

- a lifecycle row (`phase` set) carries no `command`, `exit_code`, `started_at` or `completed_at`; its phase is `session_started` without `terminated_by`, or `session_ended` without `listener_endpoint` and with a valid `terminated_by` when set;
- a command row carries a `command` of 1 to 1024 bytes and neither `terminated_by` nor `listener_endpoint`.

So `{"ssh":{}}`, `{"ssh":{"command":"ls","phase":"session_started"}}`,
`{"ssh":{"phase":"session_paused"}}` and
`{"ssh":{"phase":"session_ended","listener_endpoint":"10.99.0.1:1"}}` are all
`400 malformed_session_activity`. An `ssh` `session_started` row is admitted with
or without `listener_endpoint`: plexd posts it without one, because an ssh
session binds no listener, and an older agent posts it with one. A `tcp`
`session_active` row with a `listener_endpoint`, such as
`{"tcp":{"phase":"session_active","listener_endpoint":"10.99.0.1:40000"}}`, is a
`400 malformed_session_activity` too, because the control plane refuses it with
a `400`. A record that clears those structural gates goes on to liveness
resolution.

Liveness resolves `{sid}` against the configured `sessions` block and against a
`session_id` registry that `POST /test/configure-state` (and `PUT /test/state`)
fills from every configured entry carrying a non-empty `session_id` and never
prunes, so an id drained out of the block stays distinguishable from one that
was never configured. The registry also keeps the `kind` each id was last
configured with. A configured entry whose `expires_at` is in the future is
live, and the row's populated member has to be the one its `kind` calls for (an
`ssh` member for an `ssh` entry, `k8s` for `k8s`, `tcp` for `tcp`, `desktop` for
`desktop`): a match increments `session_activity_count`, or
`session_active_count` for a `tcp` or `desktop` `session_active` row (see
below), and returns `204 No Content`, a mismatch is
a `400 malformed_session_activity` with the detail
`activity variant does not match the session's kind`, which counts on neither
counter (the spec folds the kind mismatch into the structural code). A
configured entry whose `expires_at` has lapsed is expired, an id in the registry
but no longer in the block is revoked, and an id in neither is a
`404 session_not_found`, which increments `session_activity_rejected_count`.

An expired or revoked session is dead, and like the control plane since
[plexsphere/plexsphere#931](https://github.com/plexsphere/plexsphere/issues/931)
the mock records one row on it: the `session_ended` row of an `ssh`, `tcp` or
`desktop` session, in the member its `kind` calls for (`ssh.phase`, `tcp.phase`
or `desktop.phase` set to `session_ended`). That row is answered
`204 No Content` and increments `session_activity_count`, unless the newest
lifecycle row the mock accepted for the session (a `tcp` row other than
`session_active`, a `desktop` `session_started` or `session_ended` row, or an
`ssh` row with a `phase`) is already a `session_ended`. So a listener's end is
recorded once, and a listener bound again after it still gets its own. Every
other row on a dead session is a `409 session_expired` (expired) or
`409 session_already_revoked` (revoked) and increments
`session_activity_rejected_count`: a second `session_ended`, a
`session_started`, a `session_active` row, an `ssh` command row, the
`stream_started`, `stream_ended` and `session_declined` rows of a `desktop`
session, any row on a `k8s` session, and a row whose member does not match the
session's `kind`, which on a dead session is a `409` rather than a `400`.
Configuring the id again makes it live again. The body is captured before
validation, so
`GET /test/last-request/session_activity` holds the last posted row whether or
not it was accepted, and
[`GET /test/session-rows/{sid}`](#get-test-session-rows-sid) holds the rows of a
session in their order. The mock accepts configured sessions of any kind, so `k8s`
rows are testable against it even though plexd produces none.

A `tcp` or `desktop` `session_active` row on a live session is a touch only: the
control plane records it as an advance of the session's `last_active_at` and
appends no row to the session's activity log. The mock answers it
`204 No Content` and counts it on `session_active_count` alone, never on
`session_activity_count`, so a suite's exact arithmetic on that counter does not
move with a tunnel's traffic or a viewer's input. It is not a lifecycle row
either: it never becomes the session's newest lifecycle row, so a
`session_ended` posted after a drain is judged by the `session_started` or
`session_ended` row before it. On a revoked or expired session it takes the
`409` paths above and counts on `session_activity_rejected_count`.

Strict decoding means the accepted `tcp` fields are exactly those of
`api.TCPActivity`, `listener_endpoint` among them — a node that reports the
address its listener bound on a `session_started` row is accepted, not `400`ed as
an unknown field. The value itself is not validated.

| Status | Problem `code` | Meaning |
|---|---|---|
| `204 No Content` | — | Activity record accepted: a row on a live session, or the one `session_ended` row a dead `ssh`, `tcp` or `desktop` session records |
| `400 Bad Request` | `malformed_session_activity` | Unreadable body, strict-decode failure, a one-of / per-kind violation (a `tcp` `session_active` row with a `listener_endpoint` among them), or a row whose member does not match a live session's `kind` |
| `403 Forbidden` | `nsk_node_mismatch` | `{id}` does not match the mock node identity |
| `404 Not Found` | `session_not_found` | No session resolves for this node and session id |
| `409 Conflict` | `session_already_revoked` | The id was configured earlier and has drained out of the block since, and the row is not the one `session_ended` row such a session records |
| `409 Conflict` | `session_expired` | The configured entry's `expires_at` has lapsed, and the row is not the one `session_ended` row such a session records |

[`POST /test/configure-session-activity`](#post-test-configure-session-activity)
makes the route answer the `desktop` rows of one phase with another status.

#### Desktop rows

A `desktop` row carries a `phase` and the members the contract's table gives
that phase:

| Phase | Members beside `phase` |
|---|---|
| `session_started`, `session_active`, `stream_ended` | none |
| `stream_started` | `path`, required, `direct` or `relay`; `relay_node_id`, required beside `relay` and refused beside `direct`: a canonical lowercase UUID of a peer of the state fixture, `...a0b1` or `...a0b2`, and never the mock's own node |
| `session_declined` | `decline_reason`, required, one of the contract's eleven reasons, `no_path` among them; `decline_detail`, optional, at most 256 characters and no control character, newline and tab included |
| `session_ended` | `terminated_by`, optional, one of `ttl_expired`, `idle_timeout`, `plexd_close` and `operator_revoke` |

Any other phase, a member on a phase that does not take it, and a missing
required one are a `400 malformed_session_activity`. The mock decodes the
`desktop` member into a mock-local type that tells an empty member from one left
out, as the control plane does, so a `stream_ended` row with `"path": ""` is a
`400` too. A member sent as `null` reads as left out.

The rules of the relayed path follow section "Desktop activity rows" of the
control plane's `plexd-agent-contract.md`, read at plexsphere `22ca4725e5`. The
contract wants `relay_node_id` to name the node of a bridge Resource of the
session's Domain. The mock has no Resources, so `validDesktopRelayNodeID` takes
the fixture's peers as the bridge nodes, whatever peers a later pull lists:
they are what a suite's stand-in bridge poses as. A `no_path` decline from
plexd carries one of the details `no bridge relays`, `relay offer unavailable`
and `no candidate pair connected`; the mock checks the length and the
characters of a detail, not its text.

The contract caps the body at 8 KiB and gives these refusals codes of its own.
The mock keeps its cap and its codes for every kind:

| Case | Contract | Mock |
|---|---|---|
| A row that breaks the table, or whose member does not match the session's `kind`, or whose `relay_node_id` names no bridge node of the session's Domain | `400 invalid_session_activity` | `400 malformed_session_activity` |
| A body that does not decode, sets no or more than one member, or exceeds the cap | `400 malformed_session_activity_request` | `400 malformed_session_activity` |
| A `relay_node_id` that is no UUID | `400 malformed_session_activity_request` | `400 malformed_session_activity` |
| Any row but the ending one on an expired session | `409 session_already_revoked` | `409 session_expired` |

`validDesktopActivity` records the decision to keep this drift for the rows of
the relayed path too: it predates the relayed path, plexd posts a row once
whatever the code, and it is left out of scope.

### `GET /v1/nodes/{id}/sessions/{sid}/connections/{cid}`

The connection plexd opens for an ssh or desktop session when a `session_connect`
event asks for one. `{cid}` must be a connection that `POST /test/session-connect`
minted and is still waiting for (see [below](#post-test-session-connect)). The
route sits behind the bearer gate like every `/v1/` route, so a request without
the NSK bearer is a `401` that increments `unauthorized_count`. It then answers
in this order:

1. `{id}` other than the mock node identity: `403 nsk_node_mismatch`.
2. `{cid}` unknown, past its `expires_at`, or minted for another session: `404 session_connection_not_found`.
3. `{sid}` not found configured in the `sessions` block, or configured with an `expires_at` that has passed: `409 session_not_active`.
4. An `Upgrade` header other than `websocket`, compared case-insensitively: `426 upgrade_required`, whose own `Upgrade` header names `websocket`.

A request that passes all four is accepted as a WebSocket (`101`), and the
connection's binary messages are handed to the waiting relay as a byte stream.
The pending entry is deleted on delivery, so a second connection for the same
`{cid}` is a `404`. Every delivery increments `session_connection_count`; the
`404`, `409` and `426` answers increment `session_connection_rejected_count`.
Any method other than `GET` is a `405`.

| Status | Problem `code` | Meaning |
|---|---|---|
| `101 Switching Protocols` | — | Connection delivered to the relay waiting for `{cid}` |
| `401 Unauthorized` | `unauthorized` | The bearer-envelope gate refused the credential |
| `403 Forbidden` | `nsk_node_mismatch` | `{id}` does not match the mock node identity |
| `404 Not Found` | `session_connection_not_found` | No relay is waiting for `{cid}` on this session: unknown, expired, minted for another session, or already delivered |
| `409 Conflict` | `session_not_active` | The session is not configured, or its `expires_at` has lapsed |
| `426 Upgrade Required` | `upgrade_required` | The request is not a WebSocket upgrade: its `Upgrade` header does not name `websocket`, or its `Connection` header does not name `upgrade` |

### `PUT /v1/nodes/{id}/state/reports/{key}`

The per-key state report upsert. The mock validates `{key}` against the
control-plane grammar `^[a-z][a-z0-9._-]{0,127}$`, strict-decodes the
`api.NodeStateReportRequest` body, caps `value` at 4096 bytes, and upserts the
entry into **both** mirrored reports buckets of the state fixture
(`state.reports` and `reports.reports`), keeping each sorted by key ascending.
Success is `200 OK`.

**Request body:**

```json
{ "value": "{\"status\":\"healthy\"}", "workload_tag": "web" }
```

**Response:** `200 OK`

```json
{ "accepted_at": "2026-07-19T19:32:35Z", "key": "status.mesh" }
```

| Status | Problem `code` | Meaning |
|---|---|---|
| `200 OK` | — | Report upserted into both mirrored buckets |
| `400 Bad Request` | `invalid_report` | Key is outside the grammar, the body fails strict decoding, or `value` exceeds 4096 bytes |

**Counter:** Increments `report_put_count` on each accepted upsert.

### `DELETE /v1/nodes/{id}/state/reports/{key}`

Removes the report stored under `{key}` from both mirrored reports buckets.

| Status | Problem `code` | Meaning |
|---|---|---|
| `204 No Content` | — | Report removed |
| `400 Bad Request` | `invalid_report` | Key is outside the grammar |
| `404 Not Found` | `report_not_found` | No report exists for this key |

**Counter:** Increments `report_delete_count` on each successful delete.

### `POST /v1/nodes/{id}/metrics`

The v1 metrics ingest. The mock enforces the shared ingest header gates,
strict-decodes a **non-empty JSON array** of `api.MetricSample`, and validates
each record's `group` (closed set: `node_resources`, `tunnel_health`,
`peer_latency`, `agent_stats`), non-empty `name`, and non-zero `timestamp`.
Success is `202 Accepted` with an `IngestReceipt` whose `records` is the batch
length.

**Ingest header gates** (shared by metrics, logs, and audit, checked in order):

1. **Encoding** → `415` `ingest_encoding_unsupported` if `Content-Encoding` is anything other than empty, `identity`, or `gzip`.
2. **Sent-at** → `400` `ingest_sent_at_invalid` if `X-Plexsphere-Sent-At` is missing or not an RFC 3339 timestamp.

**Response:** `202 Accepted`

```json
{ "accepted_at": "2026-07-19T19:32:35Z", "records": 2 }
```

| Status | Problem `code` | Meaning |
|---|---|---|
| `202 Accepted` | — | Batch accepted; body is an `IngestReceipt` |
| `400 Bad Request` | `ingest_batch_malformed` | Body is not a non-empty JSON array, or a record has an out-of-set `group`, empty `name`, or zero `timestamp` |
| `400 Bad Request` | `ingest_sent_at_invalid` | `X-Plexsphere-Sent-At` missing or not RFC 3339 |
| `415 Unsupported Media Type` | `ingest_encoding_unsupported` | `Content-Encoding` other than `gzip` or `identity` |

**Counter:** Increments `metrics_count` on each accepted batch.

### `POST /v1/nodes/{id}/logs`

The v1 logs ingest. After the shared header gates, the mock splits the NDJSON
body on newlines (skipping blank lines), strict-decodes each line into
`api.LogLine`, and validates the `severity` (closed set: `emerg`, `alert`,
`crit`, `err`, `warning`, `notice`, `info`, `debug`), non-empty `message`, and
non-zero `timestamp`. A batch with no non-blank lines is malformed. Success is
`202 Accepted` with a receipt whose `records` is the line count.

| Status | Problem `code` | Meaning |
|---|---|---|
| `202 Accepted` | — | Batch accepted; body is an `IngestReceipt` |
| `400 Bad Request` | `ingest_batch_malformed` | No non-blank lines, an undecodable line, or a record with an out-of-set `severity`, empty `message`, or zero `timestamp` |
| `400 Bad Request` | `ingest_sent_at_invalid` | `X-Plexsphere-Sent-At` missing or not RFC 3339 |
| `415 Unsupported Media Type` | `ingest_encoding_unsupported` | `Content-Encoding` other than `gzip` or `identity` |

**Counter:** Increments `logs_count` on each accepted batch.

The body is captured, gzip decoded, under `logs` and retrievable via
`GET /test/last-request/logs`. Phase `12e` of the
[Docker e2e run](docker-e2e-test.md#phase-8-cont-network-policy-over-a-wireguard-peer)
reads the connection lines plexd forwards from it.

### `POST /v1/nodes/{id}/audit`

The v1 audit ingest, mirroring the logs handler: shared header gates, NDJSON
split skipping blank lines, strict decode into `api.AuditEvent`, and validation
of the `source` (closed set: `auditd`, `k8s`), non-empty `action`, non-empty
`outcome`, and non-zero `timestamp`. Success is `202 Accepted` with a receipt
whose `records` is the line count.

| Status | Problem `code` | Meaning |
|---|---|---|
| `202 Accepted` | — | Batch accepted; body is an `IngestReceipt` |
| `400 Bad Request` | `ingest_batch_malformed` | No non-blank lines, an undecodable line, or a record with an out-of-set `source`, empty `action`, empty `outcome`, or zero `timestamp` |
| `400 Bad Request` | `ingest_sent_at_invalid` | `X-Plexsphere-Sent-At` missing or not RFC 3339 |
| `415 Unsupported Media Type` | `ingest_encoding_unsupported` | `Content-Encoding` other than `gzip` or `identity` |

**Counter:** Increments `audit_count` on each accepted batch.

### `GET /releases/{tag}/{asset}`

Plays the GitHub release channel the `service.upgrade` fetcher pulls from. It lives **outside** the `/v1` namespace, mirroring the real release host rather than the control-plane API. The served assets are byte-identical copies of the `internal/upgrade` verification fixtures, embedded into the binary, so the e2e upgrade path fetches and verifies exactly what the unit tests do.

Asset matching is arch-agnostic (CI runs amd64, Docker Desktop arm64): `{asset}` must be `plexd-linux-<arch>` (the binary) or `plexd-linux-<arch>.sigstore.json` (the Sigstore bundle); anything else is a `404`. The `{tag}` selects which fixture is served:

| Tag | Binary | Bundle |
|-----|--------|--------|
| `v9.9.9` | fixture blob | valid Sigstore bundle → verification succeeds |
| `v9.9.8` | fixture blob | garbage non-JSON bundle → bundle parse fails downstream |
| anything else | `404 Not Found` | `404 Not Found` |

**Content-Type:** `application/octet-stream` for the binary, `application/json` for the bundle.

**Fixtures:** `test/e2e/mockapi/testdata/fixture.bin` and `fixture.sigstore.json`, byte-identical copies of `internal/upgrade/testdata/`. Regenerate both sets together via `make upgrade-fixture` (keyless `cosign sign-blob`); the pinned signing identity in `test/e2e/docker/plexd-e2e.yaml` changes with the fixtures.

### `GET /downloads/plexd/{asset}` {#get-downloads-plexd-asset}

Plays the control plane's plexd download mirror, which the state pull's `plexd_release` block names. Like `/releases` it lives outside `/v1` and needs no bearer, as the control plane serves it.

| `{asset}` | Answer |
|---|---|
| `linux-amd64`, `linux-arm64`, `linux-mipsle` | `200`, the fixture blob, `application/octet-stream` |
| `<platform>.sigstore.json` for those three | `200`, the fixture's valid Sigstore bundle, `application/json` |
| anything else, such as `darwin-arm64` or `linux-amd64.exe` | `404` `application/problem+json`, code `plexd_download_not_found` |

Any other method gets `405`. The served assets are the same fixtures as `/releases/v9.9.9`, so a pinned release whose `checksums` carry the fixture blob's SHA-256 verifies.

**Counter:** Increments `plexd_download_count` for each asset served; a `404` counts nowhere.

### `GET /test/assertions`

Test-only endpoint returning a snapshot of all call counters. Not part of the `/v1/` API namespace.

**Response:** `200 OK`

```json
{
  "registration_count": 0,
  "heartbeat_count": 0,
  "state_count": 0,
  "key_rotate_count": 0,
  "capabilities_count": 0,
  "endpoint_count": 0,
  "endpoint_candidates_count": 0,
  "secrets_count": 0,
  "secrets_rate_limited_count": 0,
  "report_put_count": 0,
  "report_delete_count": 0,
  "execution_callback_count": 0,
  "execution_upload_count": 0,
  "metrics_count": 0,
  "logs_count": 0,
  "audit_count": 0,
  "session_activity_count": 0,
  "session_activity_rejected_count": 0,
  "registration_rate_limited_count": 0,
  "session_active_count": 0,
  "session_connection_count": 0,
  "session_connection_rejected_count": 0,
  "session_connection_timeout_count": 0,
  "integrity_violation_count": 0,
  "handshake_report_count": 0,
  "policy_status_count": 0,
  "ingress_status_count": 0,
  "user_access_status_count": 0,
  "site_to_site_status_count": 0,
  "edge_psk_count": 0,
  "uplink_status_count": 0,
  "uplink_access_key_count": 0,
  "agent_settings_status_count": 0,
  "desktop_status_count": 0,
  "proxy_password_count": 0,
  "hook_fetch_count": 0,
  "inject_event_count": 0,
  "events_request_count": 0,
  "local_metrics_count": 0,
  "local_logs_count": 0,
  "local_audit_count": 0,
  "desktop_relay_status_count": 0,
  "desktop_relays_fetch_count": 0,
  "time_server_status_count": 0,
  "unauthorized_count": 0,
  "signed_pull_count": 0,
  "nonced_pull_count": 0,
  "plexd_download_count": 0
}
```

**Content-Type:** `application/json`

### `POST /test/inject-event`

Broadcasts a signed `Envelope` to all connected SSE clients and records it in the replay ring. The caller supplies only the identifying fields; the mock stamps the rest and signs the envelope so the agent's verifier accepts it.

**Request body:** `id`, `type`, `scope`, and `payload`. Both `id` and `type` are required. The mock replaces the `scope` the caller sends (see below).

```json
{
  "id": "evt-inject-001",
  "type": "node_state_updated",
  "scope": "node:n_abc123",
  "payload": {"node_id": "e2e-node-1"}
}
```

Injecting `action_request` is possible too, but it delivers no dispatch: like
`node_state_updated` its payload is opaque and it only nudges the agent into an
immediate reconcile. The dispatch itself must be configured into the `executions`
block via `POST /test/configure-state`. `session_setup` behaves the same way:
it carries no session, so the session must be configured into the `sessions`
block the same way.

`session_revoked` is not opaque: plexd decodes its payload, closes the session it
names when that session is live, and only then pulls. The payload must be an
object carrying `session_id`, a `jti` equal to it, `revoked_at` and
`revoke_reason`:

```json
{
  "id": "evt-e2e-sess-revoke-001",
  "type": "session_revoked",
  "scope": "node",
  "payload": {
    "session_id": "sess-e2e-revoke-001",
    "jti": "sess-e2e-revoke-001",
    "revoked_at": "2026-10-26T12:00:00Z",
    "revoke_reason": "operator_request"
  }
}
```

`revoke_reason` decides the `terminated_by` of the ending row: `operator_request`,
`policy_violation`, `identity_compromise` and `resource_decommissioned` report
`operator_revoke`, `ttl_expired` reports `ttl_expired`, `idle_timeout` reports
`idle_timeout`, and an empty or unrecognised value reports `operator_revoke`
with a Warn. A payload that does not decode (the JSON string `"{}"`, for
example), or whose `session_id` is empty or differs from its `jti`, closes
nothing; the event dispatcher logs `event handler failed`, and plexd still
pulls. The mock does not act on the payload and changes no state of its own: the
session stays live in the mock until it is dropped from the `sessions` block,
so the ending row the event produces is accepted as a row on a live session.

**Fields the mock stamps:** `scope` (`domain:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1`, replacing whatever the request sent), `issued_at` (current time), `key_id` (the current signing key id, `did:web:plexsphere.com#key-e2e` until `POST /test/rotate-signing-key`), the stream sequence (the `id:` frame line), and `signature` (a valid Ed25519 signature over `api.SignedMessage`, the SHA-512 digest of the shared canonical form `api.CanonicalBytes`).

The mock signs the way the "Signed event envelope" section of plexsphere's agent contract (`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere) specifies: the signature covers the digest, not the canonical bytes. The stamped scope is the Domain of that section's worked example. The canonical form carries only `platform` or `domain:<uuid>`, so a free-form scope such as `node:n_abc123` could not be signed at all.

**Response:** `204 No Content`

**Behavior:**

- The signed envelope is recorded in the replay ring and broadcast to all connected SSE clients in SSE wire format
- If no SSE clients are connected, the call still records the envelope in the ring (a later reconnect can replay it) and succeeds
- Non-blocking send: a client whose channel buffer is full has the event dropped
- A `rotate_keys` event additionally arms a pending key rotation for `POST /v1/keys/rotate`
- Increments `inject_event_count` on each call
- Request body is captured and retrievable via `GET /test/last-request/inject_event`

**Error:** Returns `400` if the request body is not valid JSON or is missing `id` or `type`. Returns `400` with `{"error": "mockapi: sign envelope: <cause>"}` if the payload is one the canonical form cannot carry, such as a number out of float64 range (`1e400`); that envelope is neither recorded in the replay ring nor broadcast, and `inject_event_count` does not move. Returns `405` if the HTTP method is not `POST`.

### `POST /test/configure-state`

Replaces the active `NodeStateSnapshot` fixture at runtime. Subsequent calls to `GET /v1/nodes/{id}/state` return the configured state instead of the default. The `state_count` counter continues to increment regardless of which fixture is active.

**Request body:** A full `api.NodeStateSnapshot` JSON object (same schema as the `GET /v1/nodes/{id}/state` response).

```json
{
  "peers": [],
  "reachability": null,
  "policy": null,
  "bridge": null,
  "state": {"metadata": [{"key": "custom", "value": "value"}], "data": [], "reports": []},
  "reports": null,
  "executions": [
    {
      "execution_id": "exec-e2e-001",
      "action": "system.info",
      "type": "builtin",
      "parameters": null,
      "status": "pending",
      "requested_at": "2026-01-01T00:00:00Z",
      "expires_at": "2099-01-01T00:00:00Z"
    }
  ],
  "sessions": [
    {
      "session_id": "sess-e2e-001",
      "jti": "sess-e2e-001",
      "kind": "tcp",
      "target": {"tcp": {"host": "127.0.0.1", "port": 8080}},
      "expires_at": "2099-01-01T00:00:00Z"
    }
  ],
  "failure_detection": null
}
```

Because the call replaces the **whole** fixture, a test that only wants to queue a
dispatch reads the live snapshot, splices its `executions` array in, and posts the
result back — that is what the e2e helper `configure_executions` does. The
`sessions` key works the same way, spliced by `configure_sessions`, and so does
the `hooks` key, spliced by `configure_hooks`. The `hooks` block is served as
configured, and it also decides which configured versions the
[hook version fetch](#get-v1-nodes-id-hooks-name-versions-version) serves.

The `dns` block travels the same way: the helpers splice into the live
snapshot, so the fixture's block stays unless a phase replaces it. A body
without a `dns` key stores a nil block, which the state endpoint serves as
`"dns": null`, the contract's signal that the node keeps the names it holds.
Splicing `"dns": null` does the same. A configured `dns` block without a
`records` key is served with `"records": null`, which plexd reads as no records:
the block is the full set, so the node drops the records it held. A configured
`dns` block without a `forwarding` key is served without the key, because
`api.NodeStateDNS.Forwarding` is `nil` and `omitempty` drops it. That is the
contract's signal that the node keeps the forwarding it holds. A block whose
`forwarding` holds two empty lists ends the forwarding.

The `failure_detection` block is served as configured too. A body without a
`failure_detection` key stores a nil block, which the state endpoint serves as
`"failure_detection": null`, the contract's signal that the node keeps the
failure-detection time it holds. Splicing `"failure_detection": null` does the
same. The Docker suite's
[phase `12f`](docker-e2e-test.md#phase-8-cont-failure-detection-time-from-the-state-pull)
splices values into the live snapshot with `splice_state` and reads plexd's log
after each.

The `area` block is served as configured as well, and so is the `relay_peers`
list of the relay block, which the state endpoint serves as `[]` when the
configured block holds none. A body without an `area` key, or with
`"area": null`, stores a nil block, which the state endpoint serves as
`"area": null`: the Areas do not shape the node, which releases every Area
route it holds. The decode is strict, so an `area` block with a member
`api.NodeStateArea` does not know is a `400`. The Docker suite's
[phase `12i`](docker-e2e-test.md#phase-8-cont-area-routes) splices blocks with
`splice_state`. `TestState_CarriesTheAreaBlock` checks the `null` default, a
configured block served unchanged and the refused member, and
`TestState_ReturnsRelayChild` the relay block with `"relay_peers": []`.

The `rules` of a user access provider are served as configured, an empty list
as `[]`, which lets its devices reach nothing in the mesh. A provider without
the member, or with `"rules": null`, is served without it, as a control plane
that predates device rules sends it, and the bridge forwards its traffic
unfiltered. The systemd suite's
[phase 18](systemd-e2e-test.md#_18-user-access-through-a-bridge) serves
`field-team` without the member, with an empty list and with rules.

The `time_server` member is served as configured. A body without the key serves
`{"serve":false}`, a node without the mark, while `"time_server": null` is
served as `null`: the node reads it as no change and keeps the mark it holds,
as it does with the pull of a control plane that predates the mark. The mock
always serves the key, so the pull that leaves it out is covered by plexd's
unit tests alone. `TestStateTimeServer` checks the default, configured values
byte for byte, and a signed pull that hands them to plexd's client.

**Response:** `204 No Content`

**Behavior:**

- The replacement is atomic — concurrent readers never see a partial update
- The state fixture is protected by `sync.RWMutex`
- Any valid `NodeStateSnapshot` JSON is accepted, including minimal objects with `null` blocks
- Decoding is **strict**: a misspelled or renamed key anywhere in the envelope is a `400`, not a `204` that silently stores a zero-valued block
- Each configured execution seeds the callback state machine (see below)
- A configured `signing_key` is stored (and `GetState()` returns it) but never served: `GET /v1/nodes/{id}/state` replaces it with the mock's current signing key
- A configured `mesh_ip`, and the address of the node's own entry in a configured `dns.hosts`, are stored (and `GetState()` returns them) but never served: `GET /v1/nodes/{id}/state` replaces both with the node's current mesh address. Only [`POST /test/readdress`](#post-test-readdress) moves the node
- Request body is captured and retrievable via `GET /test/last-request/configure_state`

**Execution seeding:** the configured `status` of each entry tells the mock what the
control plane already holds for that execution, so a phase can stage a mid-flight
execution rather than only a fresh one:

| Configured `status` | Seeds |
|---------------------|-------|
| `pending` | nothing — the execution stays untracked until the node's `ack` |
| `ack` / `started` | that status, so the node's next callback is validated against it |

Seeding is **seed-if-absent**: an execution the mock is already tracking is left
alone, so re-posting the same fixture can never regress an execution the node has
already advanced. The cancel rule below is the one case in which `SetState`
overwrites a tracked state.

**Cancel of a waiting target:** an entry that carries `cancel_requested_at` stages
an operator's cancel of its Execution, and the mock does what the control plane
does to a target that has not started. The status the rule reads is the tracked
one, or the configured one when the mock does not track the execution:

| Status the rule reads | Effect |
|-----------------------|--------|
| `pending` / `ack` | the execution is recorded as `cancelled`, overwriting a tracked state. The entry drains from the next pull, and the node's late `ack` or `started` is answered `409 execution_already_terminal` |
| `started` | the execution keeps its state, and the entry is served with the field |
| terminal | left alone |

A node's `cancelled` for an execution the mock never saw is still answered
`409 invalid_state_transition` by the
[legal transitions](#post-v1-nodes-id-executions-eid).

**Session issuance and revocation:** sessions seed nothing — there is no callback
state machine to stage. A configured entry is issued by the mere fact of being
served, and only while its `expires_at` is in the future: an entry with a zero or
past `expires_at` is never served at all, so it cannot be used to stage an expired
session. **Revocation is a re-post without the entry**: because the sessions block
is desired state, dropping an entry from the fixture drains it out of the next
pull, which is the node's teardown signal. There is no revocation endpoint.

**Error:** Returns `400` if the request body is not valid JSON. Returns `405` if the HTTP method is not `POST`.

**Go API:** The `Server` also exposes `SetState(api.NodeStateSnapshot)` and `GetState() api.NodeStateSnapshot` methods for direct use in Go test code without HTTP.

### `PUT /test/state`

Alias for `POST /test/configure-state`. Same behavior.

**Response:** `204 No Content`

### `POST /test/configure-endpoint`

Sets the `stale_after` TTL applied by `PUT /v1/nodes/{id}/endpoint` and
`PUT /v1/nodes/{id}/endpoint-candidates`. Lets a test shorten the TTL below the
refresh interval to exercise the deadline-driven re-report path.

**Request body:**

```json
{ "ttl_seconds": 90 }
```

**Response:** `204 No Content` when `ttl_seconds` is positive.

**Behavior:**

- `ttl_seconds` must be greater than 0; otherwise the handler returns `400` with `{"error": "ttl_seconds must be positive"}`.
- The TTL defaults to 5 minutes and is protected by `sync.RWMutex`.
- Request body is captured and retrievable via `GET /test/last-request/configure_endpoint`.

**Error:** Returns `400` if the body is not valid JSON or `ttl_seconds` is not positive. Returns `405` if the HTTP method is not `POST`.

**Go API:** The `Server` also exposes `SetEndpointTTL(time.Duration)` for direct use in Go test code.

### `POST /test/configure-capabilities`

Arms a failure of `PUT /v1/nodes/{id}/capabilities`, a refusal of its hook
metadata, or both. Lets a test exercise the agent's retry of a failed capability
report and its fallback to the short manifest entry.

**Request body:** strict-decoded: an unknown field is a `400`.

```json
{ "fail_next": 2, "refuse_hook_metadata": true }
```

**Response:** `204 No Content`.

**Behavior:**

- One POST sets both fields, so a field left out resets to its zero value: `{"fail_next": 2}` also lifts a refusal, and `{"refuse_hook_metadata": true}` also clears a pending count.
- `fail_next` sets how many of the next PUTs fail, replacing any pending count, so `0` clears one.
- An armed PUT is captured first, so `GET /test/last-request/capabilities` shows what it carried, and is then answered `500` with problem code `internal`, before validation and before `capabilities_count` moves. A body past the 1 MiB cap answers its `413` and spends no count.
- The count is decremented once per PUT, so exactly N PUTs fail, also under concurrent requests.
- `refuse_hook_metadata`, while true, answers a manifest that carries hook metadata with `400 malformed_capabilities_request` and the detail `the manifest carries an unknown field`, as a control plane that predates those fields does. Metadata is any of the six fields a short `{name, checksum}` entry leaves out on any `declared_hooks` entry, a rolled-out hook's `source` and `version` among them, or a non-empty `hook_rollout_errors`. The refusal comes right after the strict decode and ahead of every invariant, and an armed `fail_next` comes before it. The body is captured first and `capabilities_count` does not move. A manifest of short entries with no `hook_rollout_errors` passes.
- Request body is captured and retrievable via `GET /test/last-request/configure_capabilities`.

**Error:** Returns `400` if the body is not valid JSON, contains an unknown field or a value of the wrong type, or sets a negative `fail_next` (`{"error": "fail_next must not be negative"}`), and changes neither field. Returns `405` if the HTTP method is not `POST`.

### `POST /test/configure-secrets`

Arms the dials the secret handler reads: the served `current_version`, the count
of upcoming fetches that answer a `429` (`rate_limit_next`), and the
`Retry-After` seconds those `429`s carry (`retry_after_seconds`). It also
replaces the named Secrets (`secrets`), each served with a value and a version
of its own. Lets a test exercise version selection, the armed rate-limit path
and a Secret whose value plexd reads, such as a certificate, without a live
secret backend.

**Request body:** strict-decoded — an unknown field, also inside a `secrets`
entry, is a `400`. Each dial is applied only when greater than 0, so a partial
body leaves the other dials untouched.

```json
{
  "current_version": 3,
  "rate_limit_next": 2,
  "retry_after_seconds": 5,
  "secrets": [
    { "name": "tls-term", "version": 1, "value": "-----BEGIN CERTIFICATE-----\n..." }
  ]
}
```

**Response:** `204 No Content`.

**Behavior:**

- `current_version` — the version served in `X-Plexsphere-Secret-Version` for a name outside the named Secrets, and the ceiling its `?version=N` selector is checked against (a higher `?version` yields `404` `secret_version_not_found`).
- `rate_limit_next` — arms the **next N** fetches to answer `429` `per_node_rate_limited` with a `Retry-After` header, decremented exactly once per fetch so that exactly N fetches are limited; each armed response increments `secrets_rate_limited_count`. A fetch of a named Secret spends the count like any other.
- `retry_after_seconds` — the value written into the `Retry-After` header of those armed `429`s.
- `secrets` — a body that carries the member replaces the whole set of named Secrets, so `[]` clears it; a body without it, or with `null`, leaves the set alone. Each entry's `name` must match `^[a-z][a-z0-9_-]{0,62}$`, its `version` must be at least 1, and a name may appear once per call. `value` is the Secret's plaintext.
- A fetch of a named Secret serves its `value` sealed under the NSK, with the entry's `version` in `X-Plexsphere-Secret-Version`. A `?version=N` equal to that version serves the same; any other `N` yields `404` `secret_version_not_found`. Every other name keeps the fixture answer, the bearer token at `current_version`.
- Request body is captured and retrievable via `GET /test/last-request/configure_secrets`.

**Error:** Returns `400` with `{"error": "invalid request body"}` if the body is not valid JSON, contains an unknown field, or carries a `secrets` entry with a name off the grammar, a version below 1, or a name listed before it. A `400` changes neither the set nor a dial. Returns `405` if the HTTP method is not `POST`.

### `POST /test/configure-register`

Arms the token rate limit of [`POST /v1/register`](#post-v1-register): the count
of upcoming registrations that answer `429` `token_rate_limited`
(`rate_limit_next`), and the `Retry-After` seconds those answers carry
(`retry_after_seconds`). Lets a test drive plexd's wait on a bootstrap token
that the rate limit of its BootstrapToken policy refuses, without a control
plane.

**Request body:** strict-decoded: an unknown field is a `400`. Each field is
applied only when greater than 0, so a partial body leaves the other dial
untouched.

```json
{ "rate_limit_next": 1, "retry_after_seconds": 15 }
```

**Response:** `204 No Content`.

**Behavior:**

- `rate_limit_next` — arms the **next N** registrations that pass the token-state checks (step 5 of the register validation order) to answer `429` `token_rate_limited`. It is decremented exactly once per refused registration, also under concurrent requests, and each refusal increments `registration_rate_limited_count`. A refused registration records no nonce.
- `retry_after_seconds` — the value written into the `Retry-After` header of those answers. Defaults to `1`.
- Request body is captured and retrievable via `GET /test/last-request/configure_register`.

**Error:** Returns `400` if the body is empty, is not valid JSON, or contains an unknown field, and arms nothing. Returns `405` if the HTTP method is not `POST`.

### `POST /test/configure-hook-versions`

Replaces the set of published hook versions that
[`GET /v1/nodes/{id}/hooks/{name}/versions/{version}`](#get-v1-nodes-id-hooks-name-versions-version)
serves, and arms that route's `503`. Lets a test publish a version, splice its
checksum into the `hooks` block, and spoil a version to prove plexd checks it.

**Request body:** strict-decoded: an unknown field anywhere is a `400`.

```json
{
  "versions": [
    {
      "name": "e2e-rollout",
      "version": 1,
      "script_base64": "IyEvYmluL3NoCmVjaG8gZTJlLXJvbGxvdXQgdjEK",
      "description": "rolled out by the e2e suite",
      "parameters": [],
      "timeout_seconds": 30,
      "sandbox_level": "",
      "tamper": ""
    }
  ],
  "fail_next": 0
}
```

**Response:** `200 OK` with the pair and the checksum of each version, in the
order configured. The checksum is the standard-base64 SHA-256 of the script as
configured, which is what the `hooks` block names, so a test splices it in:

```json
{ "versions": [ { "name": "e2e-rollout", "version": 1, "checksum": "<standard base64 SHA-256>" } ] }
```

**Behavior:**

- One POST replaces the whole set and the count, so a field left out empties the set or clears the count. A test that keeps a version served lists it again in every call.
- `name` must match `^[a-z0-9][a-z0-9_-]{0,62}$` and `version` must be at least 1, and a pair may be configured once per call.
- `script_base64` must be standard base64. `description`, `parameters`, `timeout_seconds` and `sandbox_level` go into the signed payload as configured, an empty `sandbox_level` as `none`.
- `tamper` is `""`, `"script"`, or `"signature"`; see [the route](#get-v1-nodes-id-hooks-name-versions-version).
- `fail_next` sets how many of the next fetches that pass the `403` and `404` gates answer `503 signing_unavailable`.
- Every version of one call gets the same `issued_at`, the time of the call.
- Request body is captured and retrievable via `GET /test/last-request/configure_hook_versions`.

**Error:** Returns `400` with an `error` for a body that is not valid JSON, an unknown field, a negative `fail_next`, or an entry with a name off the grammar, a version below 1, a pair configured before it, a `script_base64` that is not standard base64, or an unknown `tamper`, the last five naming the entry as `versions[<i>]`. A `400` changes nothing. Returns `405` if the HTTP method is not `POST`.

### `POST /test/configure-uplink-keys`

Replaces the set of uplink access keys that
[`GET /v1/nodes/{id}/uplinks/{uplink_node_id}/access-keys/{key_id}`](#get-v1-nodes-id-uplinks-uplink-node-id-access-keys-key-id)
serves.

**Request body:** strict-decoded: an unknown field anywhere is a `400`.

```json
{
  "keys": [
    {
      "uplink_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3",
      "key_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1",
      "name": "site-e2e",
      "secret": "<32 to 256 bytes of 0x21 to 0x7E>",
      "unavailable": false
    }
  ]
}
```

**Response:** `204 No Content`.

**Behavior:**

- One POST replaces the whole set, so `{"keys":[]}` serves none.
- `uplink_node_id` and `key_id` must be lowercase UUIDs, and a pair may be configured once per call.
- `name` must not be empty and must hold no `:`.
- `secret` must be 32 to 256 bytes of 0x21 to 0x7E, the bounds of the control plane's keys, unless `unavailable` is true: such an entry answers `503` and its secret is never served.
- Request body is captured and retrievable via `GET /test/last-request/configure_uplink_keys`.

**Error:** Returns `400` with an `error` for a body that is not valid JSON, an unknown field, or an entry that breaks a rule above, naming it as `keys[<i>]`. A `400` changes nothing. Returns `405` if the HTTP method is not `POST`.

### `POST /test/configure-proxy-passwords`

Replaces the set of proxy passwords that
[`GET /v1/nodes/{id}/proxy-passwords/{password_id}`](#get-v1-nodes-id-proxy-passwords-password-id)
serves.

**Request body:** strict-decoded: an unknown field anywhere is a `400`.

```json
{
  "passwords": [
    {
      "password_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1",
      "password": "<1 to 256 bytes>",
      "unavailable": false
    }
  ]
}
```

**Response:** `204 No Content`.

**Behavior:**

- One POST replaces the whole set, so `{"passwords":[]}` serves none.
- `password_id` must be a lowercase UUID, and an id may be configured once per call.
- `password` must be 1 to 256 bytes, the bounds of an envelope plexd opens, unless `unavailable` is true: such an entry answers `503` and its password is never served.
- The fetch serves every configured id. A suite delivers a proxy that names one through the `agent_settings` block of [`POST /test/configure-state`](#post-test-configure-state).
- Request body is captured and retrievable via `GET /test/last-request/configure_proxy_passwords`.

**Error:** Returns `400` with an `error` for a body that is not valid JSON, an unknown field, or an entry that breaks a rule above, naming it as `passwords[<i>]`. A `400` changes nothing. Returns `405` if the HTTP method is not `POST`.

### `POST /test/configure-events`

Flips the event stream between `streaming` (the default) and `descoped`. Descoping
makes `GET /v1/nodes/{id}/events` answer the spec's `501`
`signed_event_bus_not_provisioned` and closes every open stream through its `done`
channel; `streaming` restores normal service. Lets a test exercise the agent's
pull-only delivery mode without a live control plane.

**Request body:** strict-decoded — an unknown field is a `400`. `mode` is a closed
enum: `streaming` or `descoped`.

```json
{ "mode": "descoped" }
```

**Response:** `204 No Content`.

**Behavior:**

- `descoped` — the events endpoint answers `501` `signed_event_bus_not_provisioned`, and every currently open stream is closed. The replay ring keeps recording injected envelopes while descoped.
- `streaming` — normal service is restored; new connections open streams again.
- Request body is captured and retrievable via `GET /test/last-request/configure_events`.

**Error:** Returns `400` if the body is not valid JSON, contains an unknown field, or carries a `mode` other than `streaming` or `descoped`. Returns `405` if the HTTP method is not `POST`.

### `POST /test/session-token`

Mints the token a mediated ssh session logs in with, or the one a viewer of a
desktop session sends in its `hello`: a compact JWS signed with the mock's
current signing key, the key `POST /v1/register` hands out as
`signing_public_key` and every state pull carries in `signing_key`, so plexd and
its session helper accept it the way they accept a token the control plane
signed with the Domain key.

**Request body:** strict-decoded: an unknown field is a `400`.

```json
{"session_id": "sess-e2e-ssh-root", "user": "root", "allowed_commands": ["uptime"], "ttl_seconds": 600}
```

```json
{"session_id": "sess-e2e-desktop", "kind": "desktop", "mode": "current_screen", "approval_required": true, "ttl_seconds": 600}
```

| Field | Meaning |
|---|---|
| `session_id` | required, the session the token is issued for |
| `kind` | `ssh` or `desktop`; `ssh` when left out |
| `user` | required for `ssh` and for the mode `new_desktop`, and refused for `current_screen` |
| `allowed_commands` | optional, `ssh` only |
| `mode` | required for `desktop`, `current_screen` or `new_desktop`, and refused for `ssh` |
| `approval_required` | optional, `desktop` only |
| `direct_path_disabled` | optional, `desktop` only: the token turns the direct path off, so the stream has the relayed path alone |
| `superuser_denied` | optional, `ssh` and the mode `new_desktop` only: the token denies the superuser, so the session may not run as an account with user id 0 |
| `ttl_seconds` | required, 1 to 3600 |

**Response:** `200 OK` with `{"token": "<header>.<claims>.<signature>"}`. The
header is `{"alg":"EdDSA","kid":"<key id>","typ":"at+jwt"}`, where `kid` is the
current signing key id (`did:web:plexsphere.com#key-e2e` until
`POST /test/rotate-signing-key`).
The claims are `iss` `plexsphere://domain/e2e`, `aud` `resource://e2e`, `sub`
`identity://e2e`, `jti` equal to `session_id`, `kind`, `target`, and `iat`, `nbf`
and `exp` in Unix seconds, with `iat` and `nbf` now and `exp` now plus
`ttl_seconds`. The `target` of an `ssh` token is
`{"kind":"ssh","user":…,"allowed_commands":…}`. The one of a `desktop` token is
`{"kind":"desktop","mode":…}`, with `user` only for `new_desktop`, and
`approval_required` and `direct_path_disabled` each only when it is `true`,
flat beside `kind` as the control plane signs them. The target of an `ssh` or a
`new_desktop` token carries `superuser_denied` as well, only when it is `true`.
An `ssh` body with a `mode`, or with `approval_required` or
`direct_path_disabled` set to `true`, is refused with the `error`
`mode, approval_required and direct_path_disabled belong to a desktop token`, and
a `current_screen` body with `superuser_denied` set to `true` with
`superuser_denied belongs to an ssh or a new_desktop token`.

The route does not look at the sessions block, so a test mints a token for a
session, a mode or an approval the block does not carry and proves that plexd
refuses it.

**Error:** Returns `400` if the body is not valid JSON, contains an unknown field, or breaks a rule of the table, which `error` then names. Returns `405` if the HTTP method is not `POST`.

### `POST /test/session-connect`

Plays the control plane's side of an attach to an ssh or desktop session, so a
test can log in, or negotiate a desktop stream, through a connection plexd
opened. The mock opens a relay port for one client and, once that client
connects, asks plexd for a connection the way the control plane does on an
attach.

**Request body:**

```json
{"session_id": "sess-e2e-ssh-root"}
```

**Response:** `200 OK` with `{"connection_id": "<uuid>", "port": N}`. The mock
mints `connection_id` in UUID form from `crypto/rand` and binds a TCP listener on
`:0`, whose port it returns.

**Behavior:**

- In the background the listener accepts one client within 60 s and then closes.
- On that accept the mock registers the pending connection with an `expires_at` 10 s ahead (the Go field `SessionConnectWait` changes the wait in in-process tests), then signs and broadcasts a `session_connect` envelope, id `evt-session-connect-<connection_id>`, whose payload carries `event_id`, `occurred_at`, `session_id`, `connection_id` and `expires_at`. The broadcast is recorded in the replay ring like any other.
- It waits until `expires_at` for plexd to open [`GET /v1/nodes/{id}/sessions/{sid}/connections/{cid}`](#get-v1-nodes-id-sessions-sid-connections-cid). A delivered connection is spliced to the client with `io.Copy` in both directions, and both close when either direction ends, so an SSH client on the port talks to plexd's session listener byte for byte, and a viewer of a desktop session exchanges the JSON lines of its negotiation.
- The mock knows no difference between the two kinds. It does not enforce the 262,144 bytes the control plane relays in each direction of a desktop negotiation, nor the 65,536 bytes of one line.
- A relay plexd never connects to closes its client at `expires_at` and increments `session_connection_timeout_count`.
- The mock publishes the event for any `session_id`, live or not, where the control plane publishes it only for a session whose newest lifecycle row is `session_started`. The connection route still judges the session when plexd connects, and the looser fixture lets a suite prove that plexd refuses an event for a session it no longer serves.
- The request body is captured and retrievable via `GET /test/last-request/session_connect`.

**Error:** Returns `400` if the body is not valid JSON or `session_id` is empty. Returns `405` if the HTTP method is not `POST`.

### `GET /test/session-rows/{sid}`

Returns the rows posted to [`POST /v1/nodes/{id}/sessions/{sid}`](#post-v1-nodes-id-sessions-sid) for one session, oldest first. The counters keep no order and `GET /test/last-request/session_activity` keeps one body, so this is where a test reads a sequence. A takeover of a desktop stream, for example, shows as two `stream_started` rows without a `stream_ended` between them.

**Response:** `200 OK` with a JSON array, `[]` for a session without a row:

```json
[
  {"status": 204, "body": {"desktop": {"phase": "session_started"}}},
  {"status": 204, "body": {"desktop": {"phase": "stream_started", "path": "direct"}}},
  {"status": 409, "code": "session_already_revoked", "body": {"desktop": {"phase": "stream_ended"}}}
]
```

**Behavior:**

- `status` is what the mock answered, and `code` the problem code of a refusal, left out for an accepted row.
- `body` is the row as posted. A body that is not valid JSON is a JSON string of it.
- Refused rows are kept too, those of a session the mock never knew among them. A row for another node's path and a body over the 16 KiB cap are not.
- A row is stored before its counter can be read: a test that saw a counter move finds the row.
- The mock keeps the newest 1024 rows over all sessions and drops the oldest beyond that.

**Error:** Returns `405` if the HTTP method is not `GET`.

### `POST /test/configure-session-activity`

Makes [`POST /v1/nodes/{id}/sessions/{sid}`](#post-v1-nodes-id-sessions-sid) answer the `desktop` rows of one phase with a chosen status. Lets a test prove that a row the control plane refuses ends no stream.

**Request body:** strict-decoded: an unknown field is a `400`.

```json
{"phase": "stream_started", "status": 500, "code": "internal"}
```

**Response:** `204 No Content`.

**Behavior:**

- The answer holds for every later `desktop` row of that phase, on every session, until the next POST replaces it. `{}` ends it.
- A row draws it once it has passed the structural checks, so a malformed row keeps its `400`. Rows of another phase and of another kind are judged as usual.
- The mock records nothing of such a row: no counter moves, and a `session_started` or `session_ended` row does not become the session's newest lifecycle row. `GET /test/session-rows/{sid}` shows the row with the configured status.
- `code` is the problem code of the answer, which carries none when it is empty or left out.
- The request body is captured and retrievable via `GET /test/last-request/configure_session_activity`.

**Error:** Returns `400` if the body is not valid JSON, contains an unknown field, names a `phase` that is none of the six, or carries a `status` outside 400 to 599, and leaves the configured answer as it was. Returns `405` if the HTTP method is not `POST`.

### `POST /test/configure-desktop-relays`

Sets what [`GET /v1/nodes/{id}/sessions/{sid}/desktop-relays`](#get-v1-nodes-id-sessions-sid-desktop-relays) answers. The offer takes its bridges from this route alone: neither the state fixture nor a [desktop relay status report](#put-v1-nodes-id-desktop-relay-status) changes it.

**Request body:** one of three bodies, strict-decoded.

```json
{"relays": [{"node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", "urls": ["turn:203.0.113.50:3478?transport=udp"]}]}
```

```json
{"status": 500, "code": "internal", "times": 2}
```

```json
{}
```

**Response:** `204 No Content`.

**Behavior:**

- `relays` replaces the bridges the offer names. An answer armed before stays armed.
- `status` and `code` arm an answer in place of the offer, for the next `times` fetches, or for every fetch when `times` is `0` or left out, until the next call. The bridges stay configured, and the offer names them again once the answer is spent.
- `{}` ends an armed answer and leaves no bridge configured, the default.
- The request body is captured and retrievable via `GET /test/last-request/configure_desktop_relays`.

**Error:** Returns `400` with an `error` member and changes nothing when:

- the body is not one JSON object, carries an unknown member, a member sent as `null` or data after the object, or carries `relays` beside `status`, `code` or `times` (`relays and an armed answer are two bodies; send them one at a time`);
- `relays` holds more than 2 entries, an entry's `node_id` is no canonical lowercase UUID other than the zero UUID, names the mock's own node or repeats the `node_id` of an earlier entry, or an entry holds fewer than 1 or more than 3 URLs or a URL that does not start with `turn:` or `turns:` followed by more;
- `status` is missing or outside 400 to 599, `code` is missing or empty, or `times` is negative.

Returns `405` if the HTTP method is not `POST`.

### `POST /test/desktop-relay-credential`

Derives the username and the credential of a relayed stream as the [offer route](#get-v1-nodes-id-sessions-sid-desktop-relays) does, for a target the suite names. The offer always names the mock's own node as the target, so a suite whose plexd under test is the bridge takes a credential for one of its mesh peers from here, and the NSK never leaves the mock. The systemd suite's phase 17 hands the answer to [`turnprobe`](#turnprobe).

**Request body:** strict-decoded: an unknown field is a `400`.

```json
{
  "bridge_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3",
  "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
  "session_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f9",
  "expires_at": "2026-12-22T12:10:00Z"
}
```

**Response:** `200 OK` with `{"username": "1:<expires_at in Unix seconds>:<session_id>:<target_node_id>", "credential": "<44 characters>"}` and `Cache-Control: no-store`. The credential is that of the username at `bridge_node_id`, derived from the mock's NSK as the offer route derives one. The mock logs neither member.

**Behavior:**

- The request body is captured and retrievable via `GET /test/last-request/desktop_relay_credential`. It holds no secret.

**Error:** Returns `400` with an `error` member if the body is not valid JSON, contains an unknown field or data after the object, names an id that is no canonical lowercase UUID other than the zero UUID, which a bridge would refuse (`<member> must be a canonical lowercase UUID other than the zero UUID`), or carries an `expires_at` that is missing or not after 1970-01-01T00:00:00Z. Returns `405` if the HTTP method is not `POST`.

### `POST /test/rotate-signing-key`

Replaces the mock's Domain signing key with a fresh Ed25519 key pair, named the
way the control plane names a key it mints for a Domain. This is what a node
enrolled before its Domain had a key of its own meets: the control plane signs
with a key the node did not get at registration, and the node learns that key
only from the state pull. The [Docker e2e run](docker-e2e-test.md) uses it to
prove that plexd installs the pulled key, verifies events signed with it, and
starts from it after a restart. Unless the body says otherwise, the outgoing
key signs a key change statement for the incoming one, so a node's walk of
`key_changes` accepts the signed pull that carries the new key.

**Request body:** optional, strict-decoded: an unknown member is a `400`. An
empty body, or one without `statement`, means `true`.

```json
{ "statement": false }
```

**Response:** `200 OK`

```json
{
  "key_id": "signing-domain-0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1-1767225600000000000",
  "public_key": "<base64 Ed25519 public key>"
}
```

The answer carries the `key_id` and `public_key` members of
`api.NodeStateSigningKey`, without `key_changes`. `key_id` is
`signing-domain-0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a1-<unix nanos>` and
`public_key` is the 32-byte public key in standard base64.

**Behavior:**

- Every later envelope, session token, registration and pull uses the new key: `POST /test/inject-event` stamps its id and signs with it, `POST /test/session-token` names it in `kid` and signs with it, and `POST /v1/register` and `GET /v1/nodes/{id}/state` hand it out.
- With `statement` `true`, the outgoing key signs a key change statement for the incoming one: an envelope of type `signing_key_change` with a fresh version 7 UUID as `id`, the mock's Domain scope, the outgoing key's id as `key_id`, the current time as `issued_at`, and an `api.SigningKeyChangePayload` that names the incoming key's `key_id` and `public_key`, signed with Ed25519 over `api.SignedMessage`. The statement joins the end of the `key_changes` every pull carries, which keeps the newest 16, as many as the control plane's.
- With `statement` `false`, the list becomes empty, as a key change without a statement ends the control plane's list. A node that holds an earlier key then finds no path to the new one and refuses the next signed pull with `no key change path`.
- The old key is gone at once: the mock keeps no grace window and signs nothing more with it. A node refuses the envelopes signed with the new key (`api: verifier: unknown signing key id`) until a pull has carried that key.
- Each call mints another key. The initial key id `did:web:plexsphere.com#key-e2e` comes back only when the server restarts.
- A Linux session helper that already pinned the earlier key at `/etc/plexd/session-signing-key` keeps verifying ssh session tokens against its pin. See [Trust anchor](../networking/secure-access-tunneling.md#trust-anchor).
- The key and its `key_changes` are guarded by one `sync.RWMutex`, so a rotation never races a signer or a pull, and no pull serves the new key without its statement. No counter moves. The request body is captured and retrievable via `GET /test/last-request/rotate_signing_key`.

**Content-Type:** `application/json`

**Error:** Returns `400` with `{"error": "invalid request body"}` if the body is not valid JSON, contains an unknown member, or holds a `statement` that is not a boolean. Returns `500` if generating the key pair or signing the statement fails. Returns `405` if the HTTP method is not `POST`.

### `POST /test/configure-pull-signature`

Sets how the mock answers every later state pull, so a suite can show that
plexd refuses a pull whose signature it cannot verify and applies nothing from
it. The [Docker e2e run](docker-e2e-test.md#phase-8-cont-signed-pull) sets
each mode in turn.

**Request body:** strict-decoded: an unknown member is a `400`.

```json
{ "mode": "omit" }
```

| `mode` | The pull is answered | A node that requires the signature refuses it with |
|--------|----------------------|----------------------------------------------------|
| `sign` | Signed, as [the state route](#get-v1-nodes-id-state) describes. A fresh mock starts in this mode | Nothing: the pull verifies |
| `omit` | With no `Plexsphere-Pull-Signature` header | `no Plexsphere-Pull-Signature header` |
| `wrong-body` | Signed over the body, which goes out with one space inserted before its trailing newline: the same JSON in other bytes | `body_sha256 differs from the body received` |
| `replay` | With the body and the header of the last pull of the same path node id answered in `sign` mode, whatever nonce came. Without such a pull the mock signs afresh | `nonce differs from the one sent` |
| `unchained-key` | With a `signing_key` that names `did:web:plexsphere.com#key-e2e-unchained` with `key_changes` `[]`, signed with that key. No statement leads to it, and the mock generates a fresh key pair for it each time the mode is set | `no key change path from <the key the node holds> to did:web:plexsphere.com#key-e2e-unchained` |

**Response:** `204 No Content`

**Behavior:**

- The mode holds for every node and every pull until the next call. The registration, every signed envelope (injected events and hook versions) and session tokens keep the mock's current key in every mode.
- `signed_pull_count` grows with each pull answered in `sign`, `wrong-body`, `replay` or `unchained-key` mode, and not with one answered in `omit` mode. See [Call Counters](#call-counters).
- The mode, the stored pulls `replay` sends and the unchained key are guarded by a `sync.Mutex`. A restarted mock starts in `sign` mode, with nothing to replay.
- The request body is captured and retrievable via `GET /test/last-request/configure_pull_signature`.

**Error:** Returns `400` with `{"error": "invalid request body"}` if the body is empty, is not valid JSON, or contains an unknown member, and `400` with `{"error": "unknown mode \"<mode>\""}` for a `mode` outside the five above, a missing one included. Returns `500` if generating the unchained key fails. Returns `405` if the HTTP method is not `POST`.

### `POST /test/readdress`

The mock's stand-in for a Domain admin who moves the node to another mesh
address. The node's address is a value the mock owns, `10.99.0.1` when it
starts. After a move, `POST /v1/register` hands out the new address, and every
state pull carries it in `mesh_ip` and in the `dns.hosts` entry of the node.
Like the control plane, the mock moves the node only while its latest accepted
heartbeat declared `mesh_readdress`. The [Docker e2e run](docker-e2e-test.md)
and the [systemd e2e run](systemd-e2e-test.md) use it to prove that plexd
follows a move while it runs, and the Docker run also proves that the node
keeps the new address across a restart.

**Request body:** strict-decoded: an unknown field is a `400`.

```json
{ "mesh_ip": "10.99.0.9" }
```

**Response:** `200 OK`

```json
{ "mesh_ip": "10.99.0.9", "previous_mesh_ip": "10.99.0.1" }
```

**Behavior:**

- The handler checks the body first. A `mesh_ip` that is no IPv4 address inside the Domain's mesh, `10.99.0.0/24`, the `domain_mesh_cidr` that `POST /v1/register` hands out, answers `400` `invalid_mesh_ip` as `application/problem+json`, with the `detail` `mesh_ip must be an IPv4 address inside 10.99.0.0/24`. A missing or empty `mesh_ip` is refused the same way. A script reads the code from the body's `code` member.
- While the latest heartbeat the mock accepted did not declare `mesh_readdress`, the call answers `409` `node_cannot_readdress` as `application/problem+json`, as the control plane refuses to move a node whose agent cannot follow. That holds from the mock's start until the first accepted heartbeat that declares it, and again after an accepted heartbeat without it. See [the heartbeat](#post-v1-nodes-id-heartbeat).
- A refused call changes nothing. A move to the current address answers `200` with the same address in both members.
- The mock publishes no event for a move, as the control plane publishes none, so the node learns its new address with its next pull. A suite sends a `node_state_updated` event through [`POST /test/inject-event`](#post-test-inject-event) to make the node pull at once.
- The address and the declared features live in memory under one `sync.RWMutex`, and the handler reads the declaration and replaces the address under one lock, so a heartbeat that withdraws `mesh_readdress` cannot land between the two. A restarted mock starts at `10.99.0.1` again, with no feature declared.
- No counter moves. The request body is captured and retrievable via `GET /test/last-request/readdress`.

**Content-Type:** `application/json` (the `invalid_mesh_ip` and `node_cannot_readdress` errors use `application/problem+json`).

**Error:** Returns `400` with `{"error": "invalid request body"}` if the body is empty, is not valid JSON, or contains an unknown field. Returns `400` `invalid_mesh_ip` and `409` `node_cannot_readdress` as described above. Returns `405` if the HTTP method is not `POST`.

### `GET /test/last-request/{endpoint}`

Returns the raw request body captured from the last call to the specified endpoint. Useful for asserting that the client sent the correct payload.

**Path parameter:** `endpoint` — the capture key (e.g., `register`, `heartbeat`, `inject_event`).

The desktop status report captures under `desktop-status`, the last report of `PUT /v1/nodes/{id}/desktop-status`.

The desktop relay routes capture under `desktop-relay-status`, the last report of `PUT /v1/nodes/{id}/desktop-relay-status`, `configure_desktop_relays`, the last body of `POST /test/configure-desktop-relays`, and `desktop_relay_credential`, the last body of `POST /test/desktop-relay-credential`. The relay offer route captures nothing.

The agent settings routes capture under `agent-settings-status`, the last report of `PUT /v1/nodes/{id}/agent-settings-status`, and `configure_proxy_passwords`, the last body of `POST /test/configure-proxy-passwords`.

The time server routes capture under `time-server-status`, the last report of `PUT /v1/nodes/{id}/time-server-status`, and `configure_ntp`, the last body of `POST /test/configure-ntp`.

**Response:** `200 OK` with `Content-Type: application/octet-stream` and the raw body bytes.

**Error:** Returns `404` if no request has been captured for the given endpoint.

## TLS Listener (Local Endpoints)

The server runs a second listener on the TLS address (`-tls-addr`, default `:8443`). This listener serves local endpoint handlers that simulate a secondary on-premises HTTPS endpoint with Bearer token authentication.

At startup `GenerateCATLSConfig()` creates an ECDSA P-256 CA and a leaf certificate signed by it for the DNS names `mock-api` (the Docker suite's name for the mock, and the name the systemd suite reaches only through a [CONNECT proxy](#get-test-proxy)), `plexd-e2e-mockapi` (the systemd suite's) and `localhost`. The Kubernetes suite reaches the mock as `mock-api.plexd-e2e`, which the leaf does not name, and its local endpoints keep `tls_insecure_skip_verify: true`. Both certificates are valid for 24 hours. The listener presents the leaf only, as a control plane behind a private CA does, and the mock serves the CA certificate as PEM at [`GET /test/tls-ca`](#get-test-tls-ca). A client either trusts that CA, by writing the PEM to a file it names in `tls_ca_file`, or skips verification with `tls_insecure_skip_verify: true`. A client that does neither refuses the leaf.

With `-api-tls-addr` set, a third listener serves the control plane API over TLS with the same certificate. It serves the same handler as `-addr`, bearer gate and `/test/` routes included, so only the transport differs. Without the flag no such listener runs, and a suite reaches the control plane over plain HTTP.

The TLS listener serves a separate `http.ServeMux` (`TLSHandler()`) with the following routes:

- `POST /local/metrics`
- `POST /local/logs`
- `POST /local/audit`
- `GET /test/assertions` (same counters as the HTTP listener)
- `GET /test/last-request/{endpoint}` (same capture store as the HTTP listener)

### `POST /local/metrics`

Accepts a metrics payload on the local endpoint. Requires Bearer token authentication.

**Authentication:** `Authorization: Bearer e2e-local-bearer-token`

**Response:** `204 No Content`

**Counter:** Increments `local_metrics_count` on each successful call.

**Error:** Returns `401 Unauthorized` if the `Authorization` header is missing, malformed, or contains the wrong token.

### `POST /local/logs`

Accepts a log payload on the local endpoint. Requires Bearer token authentication.

**Authentication:** `Authorization: Bearer e2e-local-bearer-token`

**Response:** `204 No Content`

**Counter:** Increments `local_logs_count` on each successful call.

**Error:** Returns `401 Unauthorized` if the `Authorization` header is missing, malformed, or contains the wrong token.

### `POST /local/audit`

Accepts an audit payload on the local endpoint. Requires Bearer token authentication.

**Authentication:** `Authorization: Bearer e2e-local-bearer-token`

**Response:** `204 No Content`

**Counter:** Increments `local_audit_count` on each successful call.

**Error:** Returns `401 Unauthorized` if the `Authorization` header is missing, malformed, or contains the wrong token.

### Bearer Token Resolution

The expected bearer token (`e2e-local-bearer-token`) is provisioned through the same credential chain that plexd uses in production:

1. **Registration** — `POST /v1/register` returns `nsk` as 44-char standard-padded base64; plexd decodes it into the 32-byte AES-256-GCM key
2. **Secret fetch** — `GET /v1/nodes/{id}/secrets/{key}` returns the raw AES-256-GCM envelope (`<12-byte nonce> || <ciphertext + 16-byte GCM tag>`) as an `application/octet-stream` body, with the version and KID (`e2e-nsk-kid-1`) in the `X-Plexsphere-Secret-Version` / `X-Plexsphere-Secret-KID` headers and `Cache-Control: no-store`. The envelope seals the bearer token for every key except a named Secret of [`POST /test/configure-secrets`](#post-test-configure-secrets), which is served its own value and version
3. **Decryption** — plexd opens the envelope with `nodeapi.DecryptSecret(nsk, envelope)` to recover the bearer token
4. **Authentication** — plexd sends `Authorization: Bearer e2e-local-bearer-token` on each request to the local endpoint

## DNS Stub

With `-dns-addr`, the server also runs a DNS server on that address, over UDP
and TCP, that stands in for the resolvers a forwarding setting names. A suite
configures a forward zone or a catch-all whose resolver is the mock's address,
and a name that resolves to `198.51.100.53` (`DNSStubAddress`, from TEST-NET-2)
has passed through the agent's resolver to the stub. It also stands in for a
site DNS that publishes uplink Nodes with DNS-SD, under the domains
[`PUT /test/dnssd/{domain}`](#put-test-dnssd-domain) sets. The stub answers
queries from any source. A name under no set DNS-SD domain gets:

| Query | Reply |
|-------|-------|
| A name whose first label is `nx`, in any case | `NXDOMAIN`, no record |
| A name whose first label is `drop`, in any case | No reply at all, over UDP or TCP |
| Any other `A` query | `NOERROR`, one `A` record `198.51.100.53` with a TTL of 10, owned by the question's name |
| Any other type | `NOERROR`, no record |
| A message that does not parse, has no question, or has QR set | No reply |

A name equal to or under a set DNS-SD domain `D` gets, for each instance of
`D`:

| Query | Reply |
|-------|-------|
| `PTR` at `_plexd-uplink._tcp.D.` | `NOERROR`, one `PTR` record per instance, to `<name>._plexd-uplink._tcp.D.`; none for a domain without instances |
| `SRV` at `<name>._plexd-uplink._tcp.D.` | `NOERROR`, one `SRV` record with the instance's priority, weight and port and the target `<target>.D.` |
| `TXT` at `<name>._plexd-uplink._tcp.D.` | `NOERROR`, one `TXT` record with the instance's strings, or one empty string for an instance without any (RFC 6763 §6.1) |
| `A` at `<target>.D.` | `NOERROR`, one `A` record with the instance's address |
| Any other type at one of these names | `NOERROR`, no record |
| Any other name under `D`, `D` itself included | `NXDOMAIN`, no record |

Names compare in any letter case, and every record has a TTL of 10 and the
question's name as its owner. A name under two set domains is answered by the
longer one. The `nx` and `drop` rules apply only to names under no set domain,
so under `D` a name whose first label is `nx` or `drop` gets the rules of `D`.
Two instances with one target and one address give one `A` record. Through the
Go API, an instance whose `Address` is not an IPv4 address leaves its target
without an `A` record, and a record that DNS cannot carry, such as a label
longer than 63 bytes or a port above 65535, leaves the query it answers
without a reply; the HTTP route refuses both. The stub counts every `PTR`,
`SRV` and `TXT` query for a name under a set domain, over UDP and TCP and
whatever its answer, `NXDOMAIN` included. The counts start at zero with the
stub and survive the deletion of the domain.

Every reply carries the query's ID, opcode, RD bit and question as received,
sets QR and RA, and leaves AA clear. It carries an OPT record with a UDP payload
size of 1232 when the query carried one, as a real resolver does, so a client
that sent EDNS keeps using it. TCP frames each message with a two-byte length,
takes several queries per connection, and closes a connection that sends no
complete query within 10 seconds. The stub logs nothing itself.

```go
func ListenDNS(addr string) (*DNSStub, error)
func (s *DNSStub) Addr() netip.AddrPort
func (s *DNSStub) Serve(ctx context.Context) error

type DNSSDInstance struct {
    Name, Target, Address  string // Target is relative to the domain
    Port, Priority, Weight int
    TXT                    []string
}

func (s *DNSStub) SetDNSSDDomain(domain string, instances []DNSSDInstance)
func (s *DNSStub) DeleteDNSSDDomain(domain string) bool
func (s *DNSStub) DNSSDQueries() map[string]int // keys PTR, SRV and TXT

func (s *Server) SetDNSStub(stub *DNSStub)
```

`SetDNSSDDomain` replaces what the stub published under the domain, keeps a
copy of the instances, and compares the domain in any letter case without its
trailing dot. `DeleteDNSSDDomain` reports whether the domain was set; its names
then get the answers of the set domain they lie under, or those of a name under
no set domain. `DNSSDQueries` returns every key. All three are safe to call
while the stub serves. `SetDNSStub` hands the stub to the `/test/dnssd` routes,
which the binary does with `-dns-addr`.

`ListenDNS` binds UDP first and TCP on the port UDP got. With port 0 the kernel
chooses the UDP port, and when TCP refuses that port each later try draws a
port from the dynamic ports, 49152 to 65535, at random and binds both on it, up
to ten tries in all. A fresh port from the kernel would be the neighbour of the
refused one on Windows, which keeps runs of 100 and more neighbouring ports
reserved for one protocol and still hands them out to the other on port 0. A
failure of either bind closes the socket that did bind and returns
`mockapi: listen dns <addr>: <cause>`. `Addr` returns the bound address,
unmapped. `Serve` answers until its context ends, then closes both sockets and
every open connection and returns `nil`; a UDP read or a TCP accept that fails
before that is returned.

The binary binds the stub after the HTTP and the TLS listener and logs
`DNS stub started` with `addr`, the bound address, which reads `[::]:53` for
`-dns-addr :53` on a dual-stack host. A failed bind logs `DNS stub listen failed`
with `addr` and `error` and exits 1. A `Serve` that fails later logs
`DNS stub serve failed` with `error`, and the HTTP servers keep running.

The image runs as uid 65534, which binds port 53 in a Docker container because
Docker sets `net.ipv4.ip_unprivileged_port_start` to 0 there. The Docker and
systemd e2e suites start the mock with `-dns-addr :53`. The image's default CMD
and the Kubernetes manifest (`test/e2e/kubernetes/mock-api-manifests.yaml`) run
no stub, because a kind Pod does not get that sysctl.

## NTP Stub

With `-ntp-addr`, the server also runs an NTP server on that address, over UDP,
that stands in for the servers `ntp_servers` names. It gives the clock of the
mock's host plus an offset, so a suite can tell the time a node took from it
from the time they share, and one mock per server lets the offset name the
server a node follows. It answers queries from any source. A query is a
datagram of at least 48 bytes of mode 3 and version 1 to 4, and gets one
48-byte header:

| Field | Value |
|-------|-------|
| Leap indicator, stratum | Those of [`POST /test/configure-ntp`](#post-test-configure-ntp), 0 and 1 by default |
| Version, poll | Those of the query |
| Mode, precision | 4, and -20, about a microsecond |
| Root delay, root dispersion | 0 |
| Reference id | `LOCL` for stratum 1, `INIT` for stratum 0, and `198.51.100.123` for any other stratum, an address of TEST-NET-2, so no node takes it for its own |
| Origin timestamp | The query's transmit timestamp |
| Reference, receive and transmit timestamp | The host's clock plus `offset_seconds`: the first two when the query arrived, the last when the reply was built |

A datagram of another mode or version, or of less than 48 bytes, gets no reply
and does not count. While `drop` is set a query gets none either, but it
counts: [`GET /test/ntp`](#get-test-ntp) returns every query since the stub
started. A query counts before its reply is sent, so a client that holds the
reply finds it counted. The stub has no kiss code but `INIT`, so `RATE`, `DENY`
and `RSTR` are left to plexd's unit tests. It logs nothing itself.

```go
type NTPAnswer struct {
    OffsetSeconds int64 // the members carry their JSON names of POST /test/configure-ntp
    Drop          bool
    Leap          uint8
    Stratum       uint8
}

func ListenNTP(addr string) (*NTPStub, error)
func (s *NTPStub) Addr() netip.AddrPort
func (s *NTPStub) SetAnswer(a NTPAnswer)
func (s *NTPStub) Queries() int64
func (s *NTPStub) Serve(ctx context.Context) error

func (s *Server) SetNTPStub(stub *NTPStub)
```

`ListenNTP` binds the address and returns `mockapi: listen ntp <addr>: <cause>`
when that fails. `Addr` returns the bound address, unmapped, with the port the
kernel chose for port 0. `SetAnswer` and `Queries` are safe to call while the
stub serves. `Serve` answers until its context ends, then closes the socket and
returns `nil`; a read that fails before that is returned. A stub serves once.
`SetNTPStub` hands the stub to `POST /test/configure-ntp` and `GET /test/ntp`,
which the binary does with `-ntp-addr`.

The stub writes the header itself rather than importing the packet code of
`internal/timeserver`, so it checks plexd rather than itself. `TestNTPStub`
pins the answers, the count, the refusals of the route and the freed port.

The binary binds the stub after the DNS stub and logs `NTP stub started` with
`addr`, the bound address. A failed bind logs `NTP stub listen failed` with
`addr` and `error` and exits 1. A `Serve` that fails later logs
`NTP stub serve failed` with `error`, and the HTTP servers keep running.

The image runs as uid 65534, which binds port 123 in a Docker container for the
reason it binds port 53 there. The [systemd suite](systemd-e2e-test.md#_27-time-server)
runs the image twice more with `-ntp-addr :123`, as the two NTP servers of its
time server phase. They stay up while the suite pauses the mock that plays the
control plane. No other suite runs the stub.

## Call Counters

The server tracks API calls using `sync/atomic.Int64` counters. Each endpoint increments its counter atomically before writing the response, ensuring accurate counts under concurrent access.

| Counter | Incremented By |
|---------|---------------|
| `registration_count` | `POST /v1/register` |
| `heartbeat_count` | `POST /v1/nodes/{id}/heartbeat` |
| `state_count` | `GET /v1/nodes/{id}/state` |
| `key_rotate_count` | `POST /v1/keys/rotate` (completed rotations only) |
| `capabilities_count` | `PUT /v1/nodes/{id}/capabilities` (accepted manifests only) |
| `endpoint_count` | `PUT /v1/nodes/{id}/endpoint` |
| `endpoint_candidates_count` | `PUT /v1/nodes/{id}/endpoint-candidates` (accepted reports only, `200`) |
| `secrets_count` | `GET /v1/nodes/{id}/secrets/{key}` (served `200` envelopes only) |
| `secrets_rate_limited_count` | `GET /v1/nodes/{id}/secrets/{key}` (armed `429` responses only) |
| `report_put_count` | `PUT /v1/nodes/{id}/state/reports/{key}` (accepted upserts only) |
| `report_delete_count` | `DELETE /v1/nodes/{id}/state/reports/{key}` (successful deletes only) |
| `execution_callback_count` | `POST /v1/nodes/{id}/executions/{eid}` (accepted callbacks only) |
| `execution_upload_count` | `PUT /exec-output/{eid}` (presigned output upload) |
| `metrics_count` | `POST /v1/nodes/{id}/metrics` |
| `logs_count` | `POST /v1/nodes/{id}/logs` |
| `audit_count` | `POST /v1/nodes/{id}/audit` |
| `session_activity_count` | `POST /v1/nodes/{id}/sessions/{sid}` (accepted rows only, `session_active` rows excepted) |
| `session_activity_rejected_count` | `POST /v1/nodes/{id}/sessions/{sid}` (liveness refusals only: `404` / `409`) |
| `registration_rate_limited_count` | `POST /v1/register` (`429` `token_rate_limited` answers of an armed token rate limit only) |
| `session_active_count` | `POST /v1/nodes/{id}/sessions/{sid}` (accepted tcp and desktop `session_active` rows only, which count on no other counter) |
| `session_connection_count` | `GET /v1/nodes/{id}/sessions/{sid}/connections/{cid}` (connections delivered to a relay) |
| `session_connection_rejected_count` | `GET /v1/nodes/{id}/sessions/{sid}/connections/{cid}` (`404` / `409` / `426` answers) |
| `session_connection_timeout_count` | `POST /test/session-connect` (relays that waited out `expires_at` without a connection) |
| `integrity_violation_count` | `POST /v1/nodes/{id}/integrity-violations` (accepted batches only, one per request regardless of batch size) |
| `handshake_report_count` | `POST /v1/nodes/{id}/handshakes` (accepted reports only, `200`) |
| `policy_status_count` | `PUT /v1/nodes/{id}/policy-status` (accepted reports only, `200`) |
| `ingress_status_count` | `PUT /v1/nodes/{id}/ingress-status` (accepted reports only, `200`) |
| `user_access_status_count` | `PUT /v1/nodes/{id}/user-access-status` (accepted reports only, `200`) |
| `site_to_site_status_count` | `PUT /v1/nodes/{id}/site-to-site-status` (accepted reports only, `200`) |
| `edge_psk_count` | `GET /v1/nodes/{id}/peers/{peer_node_id}/psk` (served `200` envelopes only) |
| `uplink_status_count` | `PUT /v1/nodes/{id}/uplink-status` (accepted reports only, `200`) |
| `uplink_access_key_count` | `GET /v1/nodes/{id}/uplinks/{uplink_node_id}/access-keys/{key_id}` (served `200` envelopes only) |
| `agent_settings_status_count` | `PUT /v1/nodes/{id}/agent-settings-status` (accepted reports only, `200`) |
| `desktop_status_count` | `PUT /v1/nodes/{id}/desktop-status` (accepted reports only, `200`) |
| `desktop_relay_status_count` | `PUT /v1/nodes/{id}/desktop-relay-status` (accepted reports only, `200`) |
| `desktop_relays_fetch_count` | `GET /v1/nodes/{id}/sessions/{sid}/desktop-relays` (every fetch the handler answers, its refusals and armed answers included; a request the bearer-envelope gate refuses does not count) |
| `time_server_status_count` | `PUT /v1/nodes/{id}/time-server-status` (accepted reports only, `200`) |
| `proxy_password_count` | `GET /v1/nodes/{id}/proxy-passwords/{password_id}` (served `200` envelopes only) |
| `hook_fetch_count` | `GET /v1/nodes/{id}/hooks/{name}/versions/{version}` (served `200` versions only) |
| `inject_event_count` | `POST /test/inject-event` |
| `events_request_count` | `GET /v1/nodes/{id}/events` (every request, including descoped `501` and `400`) |
| `local_metrics_count` | `POST /local/metrics` (TLS) |
| `local_logs_count` | `POST /local/logs` (TLS) |
| `local_audit_count` | `POST /local/audit` (TLS) |
| `unauthorized_count` | any authenticated route refused by the bearer-envelope gate |
| `signed_pull_count` | `GET /v1/nodes/{id}/state` (answers with a `Plexsphere-Pull-Signature` header only: every mode of `POST /test/configure-pull-signature` but `omit`) |
| `nonced_pull_count` | `GET /v1/nodes/{id}/state` (calls with a valid `Plexsphere-Pull-Nonce` only, which a suite's own reads never send) |
| `plexd_download_count` | `GET /downloads/plexd/{asset}` (served assets only) |

Query current values via `GET /test/assertions`.

## Wire Compatibility

All responses use the same JSON field names as the types in `internal/api`:

- `RegisterResponse` — `internal/api.RegisterResponse`
- `RegisterPeer` — `internal/api.RegisterPeer`
- `HeartbeatResponse` — `internal/api.HeartbeatResponse`
- `NodeStateSnapshot` — `internal/api.NodeStateSnapshot`
- `SnapshotPeer` — `internal/api.SnapshotPeer`
- `PolicySnapshot` / `PolicyRule` / `PortRange` — `internal/api.PolicySnapshot` / `internal/api.PolicyRule` / `internal/api.PortRange`
- `BridgeSnapshot` — `internal/api.BridgeSnapshot`
- `NodeStateBlock` / `StateEntry` — `internal/api.NodeStateBlock` / `internal/api.StateEntry`
- `NodeStateSigningKey` — `internal/api.NodeStateSigningKey`
- `SigningKeyChangePayload` / `NodeStatePullPayload` — `internal/api.SigningKeyChangePayload` / `internal/api.NodeStatePullPayload`
- `NodeStateHook` — `internal/api.NodeStateHook`
- `NodeHookVersion` / `HookVersionPayload` — `internal/api.NodeHookVersion` / `internal/api.HookVersionPayload`
- `Envelope` — `internal/api.Envelope`
- `Peer` — `internal/api.Peer`
- `RelayConfig` / `RelayAssignment` — `internal/api.RelayConfig` / `internal/api.RelayAssignment`
- `UserAccessConfig` / `UserAccessProvider` / `UserAccessDevice` / `UserAccessRule` — `internal/api.UserAccessConfig` / `internal/api.UserAccessProvider` / `internal/api.UserAccessDevice` / `internal/api.UserAccessRule`
- `IngressConfig` / `IngressRule` — `internal/api.IngressConfig` / `internal/api.IngressRule`
- `SiteToSiteConfig` / `SiteToSiteTunnel` — `internal/api.SiteToSiteConfig` / `internal/api.SiteToSiteTunnel`
- `DesktopStatusResponse` matches `internal/api.DesktopStatusResponse`. The desktop status report and the `desktop` member of a session activity row decode into mock-local structs with the members of `internal/api.DesktopStatusRequest` and `internal/api.DesktopActivity`, `relay_node_id` among them.
- `DesktopRelayConfig` matches `internal/api.DesktopRelayConfig`, the `desktop_relay` member of `BridgeSnapshot`.
- `DesktopRelayStatusResponse` matches `internal/api.DesktopRelayStatusResponse`, and the relay offer `internal/api.DesktopRelayOfferResponse` with its `internal/api.DesktopRelayOffer` entries. The desktop relay status report decodes into mock-local structs with the members of `internal/api.DesktopRelayStatusRequest` and `internal/api.DesktopRelayStatusTLS`.
- `AgentSettingsStatusResponse` matches `internal/api.AgentSettingsStatusResponse`. The agent settings report itself decodes into a mock-local struct with the members of `internal/api.AgentSettingsStatusRequest` and `internal/api.AgentSettingReportEntry`.
- `TimeServerStatusResponse` matches `internal/api.TimeServerStatusResponse`. The time server status report decodes into a mock-local struct with the one member of `internal/api.TimeServerStatusRequest`, and the five states are the mock's own list.

## Dockerfile

Multi-stage build at `test/e2e/mockapi/Dockerfile`.

| Stage | Image | Purpose |
|-------|-------|---------|
| Builder | `golang:1.27-alpine` | Compile the mock server binary and [`turnprobe`](#turnprobe) |
| Runtime | `gcr.io/distroless/static-debian12` | Minimal runtime with no shell |

### Build

From the repository root:

```bash
docker build -f test/e2e/mockapi/Dockerfile -t mockapi:latest .
```

Multi-platform build:

```bash
docker buildx build -f test/e2e/mockapi/Dockerfile \
    --platform linux/amd64,linux/arm64 \
    -t mockapi:latest .
```

### Runtime Details

| Property | Value |
|----------|-------|
| User | `65534:65534` (nobody) |
| Exposed ports | `8080` (HTTP), `8443` (TLS), `8444` (control plane TLS, with `-api-tls-addr :8444`) |
| Entrypoint | `/usr/local/bin/mockapi` |
| Default CMD | `["-addr", ":8080"]` |
| Other binaries | `/turnprobe`, owned by `65534:65534`, which the systemd suite runs with `docker exec <mock container> /turnprobe` |

Override the listen address:

```bash
docker run -p 9090:9090 mockapi:latest -addr :9090
```

Run the [DNS stub](#dns-stub) as well:

```bash
docker run mockapi:latest -addr :8080 -dns-addr :53
```

Run the [NTP stub](#ntp-stub) as well:

```bash
docker run mockapi:latest -addr :8080 -ntp-addr :123
```

### Build Optimizations

- **Module cache layer**: `go.mod` and `go.sum` are copied and downloaded before the full source, so source-only changes reuse the cached module layer.
- **Static binary**: Built with `CGO_ENABLED=0` and ldflags `-s -w` for minimal size. `turnprobe` is built the same way in a second `RUN` of the builder stage.
- **Distroless base**: No shell or package manager in the runtime image.

### turnprobe

`test/e2e/turnprobe` is the TURN client of the systemd suite's [desktop relay phase](systemd-e2e-test.md#_17-desktop-relay-on-a-bridge). It speaks to a bridge's desktop relay over UDP or TLS as a viewer's browser does, with pion/turn/v5: it allocates a relayed address, creates a permission for one peer, relays one datagram to it and checks that the relay did what the suite expects. It goes only as far as `-expect` needs: `allocate-refused` and `unreachable` end after the Allocate, and `permission-refused` after the CreatePermission.

| Flag | Meaning |
|---|---|
| `-server host:port` | the TURN server, required |
| `-transport udp\|tls` | `udp` (default), or TLS over TCP |
| `-server-name name` | with `tls` only: the name the ClientHello sends and the certificate must hold; empty is the host of `-server` |
| `-ca file` | with `tls` only: a PEM file of the roots the certificate must chain to, such as `/dev/stdin`; empty is the system's roots |
| `-username`, `-credential` | the long-term credential, both required; the credential is never printed |
| `-peer ip:port` | the address the relayed datagram goes to, a UDP echo for `-expect echo`; required, and its port is not 0 |
| `-expect outcome` | the outcome that passes, required: `echo`, `allocate-refused`, `permission-refused` or `unreachable` |
| `-timeout d` | the limit of the whole probe, positive; 10s by default |

The outcomes:

- `echo`: the Allocate and the CreatePermission for `-peer` succeed, and a datagram sent from the relayed address to `-peer` comes back with the same bytes. The probe sends it again every second until the limit.
- `allocate-refused`: the server answers the Allocate with an error response.
- `permission-refused`: the Allocate succeeds, and the server answers the CreatePermission for `-peer` with an error response.
- `unreachable`: nothing listens on `-server`, so the kernel refuses the datagram with an ICMP port unreachable or the connection with a reset. The UDP socket is connected so that the kernel's refusal reaches the probe as `ECONNREFUSED`. An Allocate without an answer is no refusal, since a firewall that drops looks the same, and an error response is none either, since it shows that a relay listens.

The probe prints one line to standard output and exits 0 when it saw the expected outcome, prints `turnprobe: want <expect>, got <what it saw>` to standard error and exits 1 otherwise, and exits 2 on a usage error. The lines of the four outcomes are:

```text
turnprobe: echo ok over <udp|tls>: relayed address <ip:port>, peer <ip:port>
turnprobe: allocate refused: error <code>[ <reason>]
turnprobe: permission for <ip> refused on relayed address <ip:port>: error <code>[ <reason>]
turnprobe: nothing listens on <server>: <error>
```

What it saw otherwise reads, for example, `no connection to <server>: …`, `allocated relayed address <ip:port>`, `permission for <ip> granted on relayed address <ip:port>` or `no echo from <peer> through relayed address <ip:port>: no answer within <timeout>`. The realm comes from the server's `401`, as it does for every pion client. pion's server sends its `401` and `403` without a reason phrase, so those read `error 401` and `error 403`.

## Usage in Tests

```go
srv := mockapi.New()
ts := httptest.NewServer(srv.Handler())
defer ts.Close()

// Use ts.URL as the base URL for plexd's API client
```

For TLS local endpoint testing:

```go
srv := mockapi.New()
tlsCfg, caPEM := mockapi.GenerateCATLSConfig()
srv.SetTLSCA(caPEM) // served by GET /test/tls-ca on srv.Handler()
ts := httptest.NewUnstartedServer(srv.TLSHandler())
ts.TLS = tlsCfg
ts.StartTLS()
defer ts.Close()

// A client that trusts caPEM verifies the leaf when it dials one of the
// leaf's names: mock-api, localhost or plexd-e2e-mockapi.

// srv.NSK() returns the raw 32-byte node secret key (the response encodes it as base64)
// srv.ExpectedBearerToken() returns "e2e-local-bearer-token"
```

## Source

- Server: `test/e2e/mockapi/mockapi.go`
- CLI entry point: `test/e2e/mockapi/cmd/mockapi/main.go`
- DNS stub: `test/e2e/mockapi/dnsstub.go`
- NTP stub: `test/e2e/mockapi/ntpstub.go`
- CONNECT proxies: `internal/proxytest/proxytest.go`
- TURN probe: `test/e2e/turnprobe/main.go`
- Tests: `test/e2e/mockapi/mockapi_test.go`, `test/e2e/mockapi/dnsstub_test.go`, `test/e2e/mockapi/ntpstub_test.go`, `test/e2e/mockapi/cmd/mockapi/main_test.go`, `test/e2e/turnprobe/main_test.go`
- Dockerfile: `test/e2e/mockapi/Dockerfile`
