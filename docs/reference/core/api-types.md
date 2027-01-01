---
title: API Types
package: internal/api
feature: PXD-0001
---

# API Types

All request/response types for the control plane API endpoints, organized by endpoint group. All types use JSON struct tags matching the API specification.

## Registration

### `POST /v1/register`

Unauthenticated (`security: []`): the bootstrap token travels in the request
body, not an `Authorization` header. Success is `201 Created`; errors use RFC
9457 `application/problem+json`. See [Control Plane API Endpoints](api-endpoints.md)
for the wire examples and error taxonomy.

**RegisterRequest**

| Field                 | Type     | JSON Tag                            | Constraints                     |
|-----------------------|----------|-------------------------------------|---------------------------------|
| `ProjectID`           | `string` | `"project_id"`                      | Required. Platform project UUID. |
| `ResourceHandle`      | `string` | `"resource_handle"`                 | Required. Platform Resource handle. |
| `BootstrapToken`      | `string` | `"bootstrap_token"`                 | Required. Format `psb_<env>_<project>_<kind>_<random>`, matching `^psb_[a-z]+_[a-z2-7]+_(node\|bridge)_[a-z2-7]{20,}$`. |
| `Nonce`               | `string` | `"nonce"`                           | Required. Fresh UUIDv4 generated per registration attempt (server-side replay protection). |
| `PublicKey`           | `string` | `"public_key"`                      | Required. Curve25519 public key as 44-char standard base64, matching `^[A-Za-z0-9+/]{43}=$`. |
| `RequestedResourceID` | `string` | `"requested_resource_id,omitempty"` | Optional. Resource ID override when substrate naming differs from the handle. |

`hostname`, `metadata`, and `capabilities` are no longer part of registration.
Capabilities are published after registration via `PUT /v1/nodes/{node_id}/capabilities`.

**RegisterResponse** (`201 Created`)

| Field              | Type            | JSON Tag               | Description                        |
|--------------------|-----------------|------------------------|------------------------------------|
| `NodeID`           | `string`        | `"node_id"`            | Assigned node identifier (UUID)    |
| `MeshIP`           | `string`        | `"mesh_ip"`            | Assigned mesh IP address           |
| `SigningPublicKey` | `string`        | `"signing_public_key"` | Control plane signing public key   |
| `SigningKeyID`     | `string`        | `"signing_key_id"`     | Signing key id for rotation-aware signature verification (e.g. `did:web:plexsphere.com#key-2026-04`) |
| `NSK`              | `string`        | `"nsk"`                | Node secret key, returned exactly once: 44-char standard-padded base64 that decodes to the 32-byte AES-256-GCM key. Never sent as it is: the bearer credential is the envelope `BearerToken()` builds from the node ID and the decoded key (see [BearerToken](registration.md#bearertoken)). Decoded before use as a key |
| `PeerSnapshot`     | `[]RegisterPeer`| `"peer_snapshot"`      | Initial peer snapshot              |
| `DomainMeshCIDR`   | `string`        | `"domain_mesh_cidr"`   | Domain mesh address range (e.g. `100.64.0.0/10`) |
| `PullSigned`       | `bool`          | `"pull_signed"`        | `true` when this control plane signs every state pull; `false`, or absent from a control plane that predates the signature, when it signs none. A node that reads `true` refuses every pull without a valid signature from its first pull on: the registrar keeps it as `NodeIdentity.PullSignatureRequired` (see [Registration](registration.md#nodeidentity)) |

**RegisterPeer**

| Field              | Type     | JSON Tag                       | Description                     |
|--------------------|----------|--------------------------------|---------------------------------|
| `NodeID`           | `string` | `"node_id"`                    | Peer node ID                    |
| `MeshIP`           | `string` | `"mesh_ip"`                    | Peer mesh IP address            |
| `PublicKey`        | `string` | `"public_key"`                 | Peer Curve25519 public key      |
| `FallbackEndpoint` | `string` | `"fallback_endpoint,omitempty"`| Optional fallback WireGuard endpoint |

`RegisterPeer` is deliberately narrow: it carries **no** `psk`, `allowed_ips`, or
`endpoint`. The reconciliation peer shape is `SnapshotPeer` (see
[State](#state)), used by `GET /v1/nodes/{node_id}/state`.

**Peer**

`Peer` is the internal WireGuard programming shape. The wireguard package builds
it from a `SnapshotPeer` (see [State](#state)) and never reads it off the wire:
the state pull carries `SnapshotPeer`, and plexd never decodes the payloads of the
SSE `peer_*` events.

| Field        | Type       | JSON Tag       | Description                |
|--------------|------------|----------------|----------------------------|
| `ID`         | `string`   | `"id"`         | Peer node ID               |
| `PublicKey`  | `string`   | `"public_key"` | WireGuard public key       |
| `MeshIP`     | `string`   | `"mesh_ip"`    | Mesh IP address            |
| `Endpoint`   | `string`   | `"endpoint"`   | First entry of `Endpoints`, or empty when the peer has no endpoint to dial |
| `Endpoints`  | `[]string` | `"endpoints,omitempty"` | The peer's dial order: the endpoints the WireGuard manager tries one after another until a handshake completes (see [Dial order](../networking/wireguard.md#dial-order)) |
| `Fallbacks`  | `[]string` | `"fallbacks,omitempty"` | The peer's relays as they end `Endpoints`, in dial order: the relay of its assigned bridge first, then its standby relays. Nil when the peer has no relay. Endpoint selection holds each relay as long as the entries before the first relay took together, and only a peer that connected over a relay dials the standbys (see [The trial](../networking/wireguard.md#the-trial)) |
| `AllowedIPs` | `[]string` | `"allowed_ips"`| `mesh_ip/32` followed by `RoutedSubnets`, derived locally |
| `PSK`        | `string`   | `"psk"`        | Edge PSK fetched for the peer's current public key, standard base64; empty when plexd holds none |
| `RoutedSubnets` | `[]string` | `"routed_subnets,omitempty"` | The entries of the peer's `routed_subnets` this node accepted that are no shared subnet, in the list's order and in canonical form, followed by the shared subnets whose holder the peer is, then by the prefixes of the Area routes whose holder the peer is, each of the two groups sorted by address and then by prefix length; nil when the list is empty. The WireGuard manager routes each through the mesh interface, except an Area prefix inside the mesh prefix, which the interface address routes there already (see [Routed subnets](../networking/wireguard.md#routed-subnets), [Shared subnets](../networking/wireguard.md#shared-subnets) and [Area routes](../networking/wireguard.md#area-routes)) |

## Heartbeat

### `POST /v1/nodes/{node_id}/heartbeat`

**HeartbeatRequest**

| Field            | Type             | JSON Tag            | Description                    |
|------------------|------------------|---------------------|--------------------------------|
| `ClientNow`      | `time.Time`      | `"client_now"`      | RFC 3339 UTC send time, stamped fresh per request; the server rejects a skew above 60s |
| `BinaryChecksum` | `string`         | `"binary_checksum"` | SHA-256 of the running binary (64-char hex or 44-char base64 of 32 bytes) |
| `BinaryVersion`  | `string`         | `"binary_version"`  | Build version (`dev` when unset); never empty |
| `NATSummary`     | `map[string]any` | `"nat_summary"`     | Always a JSON object: `{}` before discovery, else `{"endpoint", "nat_type"}` |
| `Features`       | `[]string`       | `"features,omitempty"` | The features the node declares, such as `FeatureMeshReaddress`, `FeatureAreaRoutes`, `FeatureDesktopRelay`, `FeatureUserAccessPolicy` and `FeatureAreaForwarding`; a nil or empty list leaves the member off |
| `ForwardingBlocked` | `[]ForwardingBlocked` | `"forwarding_blocked,omitempty"` | Each direction of a path the node forwards that a forward chain outside plexd drops and plexd did not open, at most `MaxForwardingBlocked` entries sorted by `Path`, `ID`, `In` and `Out`; a nil or empty list leaves the member off |
| `Platform` | `*NodePlatform` | `"platform,omitempty"` | The platform the node runs on; a nil value leaves the member off. `plexd up` sets it on every heartbeat |
| `ControlPlanePath` | `*ControlPlanePath` | `"control_plane_path,omitempty"` | The path the node reaches the control plane on; a nil value leaves the member off. `plexd up` sets it on every heartbeat |

`nat_summary` is a `map[string]any` rather than a nil-able pointer so it always
marshals to an object: a nil map would emit `null`, which the control plane
rejects with `malformed_heartbeat_request`.

`features`, `forwarding_blocked`, `platform` and `control_plane_path` are the
only members with `omitempty`, so a request with all four unset carries the
four required members, which a control plane that predates them accepts. Such a
control plane refuses a heartbeat that carries any of the four with
`malformed_heartbeat_request`, and `plexd up` sends `platform` and
`control_plane_path` on every heartbeat (see
[Upgrade order](heartbeat-service.md#upgrade-order)). The constant
`FeatureMeshReaddress` is `"mesh_readdress"`: a node declares it when it
applies a changed `NodeStateSnapshot.MeshIP` while it runs, and the control
plane moves a node to another mesh address only while the node's latest
heartbeat declared it (see
[Mesh address changes](../networking/wireguard.md#mesh-address-changes)).

| Constant | Value | Description |
|---|---|---|
| `FeatureMeshReaddress` | `"mesh_readdress"` | The node applies a changed `NodeStateSnapshot.MeshIP` while it runs |
| `FeatureAreaRoutes` | `"area_routes"` | The node applies `NodeStateSnapshot.Area`. The control plane shapes a node's peers by its Area only while the node's latest heartbeat declared it |
| `FeatureAreaForwarding` | `"area_forwarding"` | The node also forwards between its peers as a border Node. The control plane counts a marked border Node active only while it declared both. Only a Linux node declares it |
| `FeatureDesktopRelay` | `"desktop_relay"` | The node keeps to `SessionTargetDesktop.DirectPathDisabled`, fetches the relay offer for every attach (`FetchDesktopRelays`) and streams through a bridge's relay. In a Domain whose `desktop_direct_path_disabled` setting is on, the control plane issues a `desktop` session only on a node whose latest heartbeat declared it, and answers any other with `409 desktop_relay_not_served`. Only a Linux node on amd64 or arm64 that serves desktop sessions and whose WireGuard interface came up declares it |
| `FeatureUserAccessPolicy` | `"user_access_policy"` | The bridge judges what the devices of a user access provider send into the mesh by `UserAccessProvider.Rules`, and reports a provider whose rules it cannot apply `down` with `policy_not_applied`. The control plane opens the destinations of a Policy whose source is a provider or a device only while the bridge's latest heartbeat declared it. Only a bridge that serves user access with `policy.enabled` on declares it |

`plexd up` declares `FeatureMeshReaddress`, `FeatureAreaRoutes`,
`FeatureDesktopRelay`, `FeatureUserAccessPolicy` and `FeatureAreaForwarding` in
this order, each only when the node can do it (see
[Declaring the features](../networking/wireguard.md#declaring-the-features)).

**ForwardingBlocked**

One direction of a path the node forwards that a forward chain outside plexd
drops and plexd did not open. It names the first blocker plexd did not open:
nftables chains come first, by family, table and chain name, then the legacy
iptables `filter` table. Only the Linux
[host firewall guard](../networking/host-firewall.md#the-heartbeat-report)
fills it.

| Field     | Type     | JSON Tag            | Description |
|-----------|----------|---------------------|-------------|
| `Path`    | `string` | `"path"`            | The kind of path, one of the `ForwardingPath` constants |
| `ID`      | `string` | `"id,omitempty"`    | The provider ID of a `user_access` path and the tunnel ID of a `site_to_site` path; absent for the other two |
| `In`      | `string` | `"in"`              | The interface the packet arrives on |
| `Out`     | `string` | `"out"`             | The interface the packet leaves through |
| `Backend` | `string` | `"backend"`         | The firewall that drops the direction, one of the `ForwardingBackend` constants |
| `Table`   | `string` | `"table"`           | `"<family> <name>"` as nft prints it (`"ip filter"`) for `nftables`, and `"filter"` for `iptables_legacy` |
| `Chain`   | `string` | `"chain"`           | The base chain whose verdict drops the direction (`"FORWARD"`) |
| `Reason`  | `string` | `"reason"`          | Why plexd did not open the direction, one of the `ForwardingBlocked` reason constants |

| Constant | Value | Description |
|---|---|---|
| `ForwardingPathAreaTransit` | `"area_transit"` | A border Node's transit between peers of an Area: the mesh interface to itself |
| `ForwardingPathBridgeAccess` | `"bridge_access"` | Bridge mode's access routes: the mesh interface to `bridge.access_interface`, and back |
| `ForwardingPathUserAccess` | `"user_access"` | A user access provider: the mesh interface to the provider's interface, and back |
| `ForwardingPathSiteToSite` | `"site_to_site"` | A site-to-site tunnel: the mesh interface to the tunnel's link, and back |
| `ForwardingBackendNftables` | `"nftables"` | A base chain on the forward hook of an nftables table of family `ip` or `inet` |
| `ForwardingBackendIptablesLegacy` | `"iptables_legacy"` | `FORWARD` of the legacy iptables `filter` table |
| `ForwardingBlockedPolicyDisabled` | `"policy_disabled"` | `policy.enabled` is false, so plexd opens nothing |
| `ForwardingBlockedOpeningDisabled` | `"opening_disabled"` | `policy.open_host_firewall` is false |
| `ForwardingBlockedLegacyBackend` | `"legacy_backend"` | The legacy iptables `filter` table drops the direction, and plexd only reads that table |
| `ForwardingBlockedOpenFailed` | `"open_failed"` | plexd's insert of its accept failed |

`MaxForwardingBlocked` is the most entries `ForwardingBlocked` carries:
`1 + 2 + 2*MaxUserAccessStatusProviders + 2*MaxSiteToSiteStatusTunnels`, one
`area_transit` direction, two `bridge_access` directions, and two directions per
user access provider and per site-to-site tunnel a status report can hold,
1,027 in all.

The in-memory NAT discovery result that feeds `nat_summary` is
[`nat.DiscoveryResult`](../networking/nat-traversal.md#discoveryresult); it is
never serialized on its own.

**NodePlatform**

The heartbeat's `platform` member, the contract's `NodePlatform`. `plexd up`
fills it once per run with `hostinfo.Read`, which holds each value to the
control plane's rules first (see
[Request Payload](heartbeat-service.md#request-payload)).

| Field          | Type     | JSON Tag                   | Description |
|----------------|----------|----------------------------|-------------|
| `OS`           | `string` | `"os"`                     | `runtime.GOOS` of the running binary, such as `linux` |
| `Arch`         | `string` | `"arch"`                   | `runtime.GOARCH` of the running binary, such as `amd64` |
| `Kernel`       | `string` | `"kernel,omitempty"`       | The kernel release, at most `MaxPlatformKernelBytes` bytes of UTF-8 without a rune below U+0020 or U+007F; empty leaves the key off |
| `Distribution` | `string` | `"distribution,omitempty"` | The operating system's name, at most `MaxPlatformDistributionBytes` bytes of UTF-8 under the same rule; empty leaves the key off |

| Constant | Value | Description |
|---|---|---|
| `MaxPlatformKernelBytes` | `64` | The most bytes `Kernel` holds. plexd leaves off a longer kernel release and never cuts it |
| `MaxPlatformDistributionBytes` | `128` | The most bytes `Distribution` holds. plexd cuts a longer one at the last whole UTF-8 character within the limit |

**ControlPlanePath**

The heartbeat's `control_plane_path` member: the path the agent reaches the
control plane on. It never carries an address. `ControlPlane.Path()` returns it
(see [HTTP Proxy](control-plane-client.md#http-proxy)).

| Field          | Type     | JSON Tag                     | Description |
|----------------|----------|------------------------------|-------------|
| `Kind`         | `string` | `"kind"`                     | One of the `ControlPlanePath` constants |
| `UplinkNodeID` | `string` | `"uplink_node_id,omitempty"` | Set for `uplink` only, and absent for the other kinds |

| Constant | Value | Description |
|---|---|---|
| `ControlPlanePathDirect` | `"direct"` | Route 0 of a client built without a `ProxyURL`: the client connects to the control plane directly |
| `ControlPlanePathProxy` | `"proxy"` | Route 0 of a client built with a `ProxyURL`: the client connects through the proxy |
| `ControlPlanePathUplink` | `"uplink"` | A route through an uplink Node, named by `UplinkNodeID`; see [Paths to the Control Plane](control-plane-client.md#paths-to-the-control-plane) |

**HeartbeatResponse**

| Field        | Type        | JSON Tag        | Description                       |
|--------------|-------------|-----------------|-----------------------------------|
| `AcceptedAt` | `time.Time` | `"accepted_at"` | Server receive time (used for skew estimation) |
| `Reconcile`  | `bool`      | `"reconcile"`   | Whether to trigger reconciliation |
| `RotateKeys` | `bool`      | `"rotate_keys"` | Whether to rotate keys            |

## State

### `GET /v1/nodes/{node_id}/state`

**NodeStateSnapshot**

The desired-state envelope. Every block key is **always present on the wire**: a
`null` value means "block not populated", never "field absent", so the differ
distinguishes a nil pointer from a populated block. None of the twenty-one
fields carry `omitempty`.

| Field          | Type                   | JSON Tag         | Description                                              |
|----------------|------------------------|------------------|---------------------------------------------------------|
| `MeshIP`       | `string`               | `"mesh_ip"`      | The mesh address the node must use, read from the node's row on every pull. A control plane that predates the member leaves the key out, which decodes to the empty string, and the node keeps its address. A value of another JSON type fails the pull's decode, as it does for `Peers` |
| `Peers`        | `[]SnapshotPeer`       | `"peers"`        | Desired peers; `[]` when empty, node_id ascending, self excluded |
| `Reachability` | `json.RawMessage`      | `"reachability"` | The control plane's verdict about this node, carried opaquely and decoded leniently by the reachability observer |
| `Policy`       | `*PolicySnapshot`      | `"policy"`       | Merged network policy block                             |
| `Bridge`       | `*BridgeSnapshot`      | `"bridge"`       | Bridge subtrees                                         |
| `State`        | `*NodeStateBlock`      | `"state"`        | Node state buckets                                     |
| `Reports`      | `*NodeStateBlock`      | `"reports"`      | Mirrors `state` today (forward-compat split)           |
| `Executions`   | `[]NodeStateExecution` | `"executions"`   | Pending action dispatches; `[]` when empty, never `null` |
| `Sessions`     | `*[]NodeStateSession`  | `"sessions"`     | Live mediated-access sessions; `[]` when empty, never `null` on the wire. A pointer, like the block fields above: a `nil` value is a block the control plane did **not** populate, which is not a teardown signal |
| `Secrets`      | `*[]NodeStateSecret`   | `"secrets"`      | The node's secret inventory, ordered by name ascending; `[]` when the node may read nothing, never `null` on the wire. A pointer, like `Sessions`: a `nil` value (the wire's `null`, or a pull from a control plane that predates the block and omits it) keeps the node API's secret index, and `[]` empties it |
| `SigningKey`   | `*NodeStateSigningKey` | `"signing_key"`  | The key the node's Domain signs envelopes and session tokens with. A `nil` value (the wire's `null`, or a pull from a control plane that predates the block and omits it) means "keep the key you hold", never "drop it" |
| `Hooks`        | `*[]NodeStateHook`     | `"hooks"`        | The published hook versions a rollout assigns the node, ordered by name ascending: the node's full desired set. A pointer, like `Secrets`: `[]` removes every rolled-out hook, and a `nil` value (the wire's `null`, which the control plane sends when it could not compute the set, or a pull from a control plane that predates the block and omits it) keeps every one |
| `DNS`          | `*NodeStateDNS`        | `"dns"`          | The mesh DNS names of the node's Domain and the node's DNS forwarding setting: the full set, never a delta, which replaces the names the node answers. A `nil` value (the wire's `null`, or a pull from a control plane that predates the block and omits it) keeps the names and the forwarding the node holds |
| `FailureDetection` | `json.RawMessage` | `"failure_detection"` | The Domain's failure-detection time, a `NodeStateFailureDetection`, carried raw like `Reachability` and decoded leniently by the WireGuard manager's dispatch handler, so a malformed block never fails the pull. A `nil` value (the wire's `null`, or a pull from a control plane that predates the block and omits it) keeps the value the node holds |
| `SharedSubnets` | `[]NodeStateSharedSubnet` | `"shared_subnets"` | Per shared site subnet of the node's Project, the bridges it may be routed through, the carrier first; the control plane sends `[]` when there is none, never `null`. A `nil` value (the wire's `null`, or a pull from a control plane that predates the block and omits it) and `[]` both mean no shared subnet. Typed, as `Peers` is, so a value of another JSON type fails the pull's decode; the WireGuard manager validates the entries (see `NodeStateSharedSubnet` below) |
| `Area` | `*NodeStateArea` | `"area"` | The node's Area and its routes to the other Areas, sent only to a node whose latest heartbeat declared `area_routes`. A `nil` value (the wire's `null`, or a pull from a control plane that predates Areas and omits it) means the Areas do not shape the node: it holds no Area route and forwards nothing between peers. Unlike `Hooks` and `SigningKey`, `null` is a state here, not "keep what you hold". Typed, as `Peers` is, so a value of another JSON type fails the pull's decode and the node keeps what it holds (see `NodeStateArea` below) |
| `StateFreshness` | `json.RawMessage` | `"state_freshness"` | How long the node may act on this desired state without a successful pull, a `NodeStateFreshness`, carried raw like `FailureDetection` and decoded leniently by the reconciler, so a malformed block never fails the pull that carries the peers and the policy. A `nil` value (the wire's `null`, or a pull from a control plane that predates the member and omits it) keeps the limit the node holds |
| `Uplink` | `*NodeStateUplink` | `"uplink"` | The node's uplink role and its Area's serving uplink Nodes. A `nil` value (the wire's `null`, or a pull from a control plane that predates the role and omits it) keeps the role the node holds. Typed, as `Area` is, so a value of another JSON type fails the pull's decode (see `NodeStateUplink` below) |
| `AgentSettings` | `json.RawMessage` | `"agent_settings"` | The values of the eight agent settings the control plane delivers to the node, a `NodeStateAgentSettings`, carried raw like `StateFreshness` and decoded member by member by the agent settings manager, so a member plexd cannot decode makes that one key `invalid` and never fails the pull. A `nil` value (the wire's `null`, or a pull from a control plane that predates the block and omits it) keeps the settings the node holds (see `NodeStateAgentSettings` below) |
| `PlexdRelease` | `json.RawMessage` | `"plexd_release"` | The plexd release the control plane pins for the node and the mirror that serves it, a `NodeStatePlexdRelease`, carried raw like `AgentSettings` and decoded by the release holder (`internal/upgrade`), so a malformed block never fails the pull. A `nil` value (the wire's `null`, or a pull from a control plane that predates the block and omits it) pins no release: the contract keeps nothing from an earlier pull. Neither diffed nor stored (see `NodeStatePlexdRelease` below) |
| `TimeServer` | `json.RawMessage` | `"time_server"` | Whether the control plane marks the node as a time server, a `NodeStateTimeServer`, carried raw like `PlexdRelease` and decoded by the time server's dispatch handler, so a member plexd cannot decode never fails the pull. The control plane sends it on every pull, never as `null`. A `nil` value (a pull from a control plane that predates the mark and omits it) and a `null` keep the mark the node holds (see `NodeStateTimeServer` below) |

Twelve members are consumed on the dispatch seam rather than by the differ.
`mesh_ip` is not desired state the differ converges on: the mesh address
dispatch handler applies it to the mesh interface and its holders on every
successful pull, and persists it into `identity.json` (see
[Mesh address changes](../networking/wireguard.md#mesh-address-changes)).
`executions` is not desired state at all — it is a delivery queue, documented
under [Executions](#executions) below. `sessions` *is* desired state, but state
the tunnel dispatcher converges on itself, documented under
[Sessions](#sessions) below. `reachability` is not state to converge on either:
the reachability observer decodes it leniently and logs the verdict when it
changes. `signing_key` has nothing to converge on: the first dispatch handler
installs and persists it (see `NodeStateSigningKey` below).
`secrets` is never diffed: the node API's `SecretIndexDispatchHandler` replaces
the secret index from it on every successful pull (see `NodeStateSecret` below).
`hooks` is never diffed either: the rollout installer's dispatch handler hands it
to the installer on every successful pull (see `NodeStateHook` below).
`dns` is never diffed either: the mesh resolver's dispatch handler builds the
names it answers and the table it forwards with from it on every successful
pull (see `NodeStateDNS` below).
`failure_detection` is never diffed either: the WireGuard manager's
`FailureDetectionDispatchHandler` decodes it on every successful pull and hands
the time to the manager (see `NodeStateFailureDetection` below).
`uplink` is never diffed either: the uplink `DispatchHandler` applies the role
on every successful pull (see `NodeStateUplink` below).
`plexd_release` is never diffed either: the release holder's dispatch handler
holds the block of every successful pull for the `service.upgrade` Executions
that pull carries (see `NodeStatePlexdRelease` below).
`time_server` is never diffed either: the time server's `DispatchHandler` hands
the mark over on every successful pull (see `NodeStateTimeServer` below).
`peers` goes to both: the differ drives the WireGuard reconcile handler
from it, and the edge PSK store reads it on the dispatch seam.
`policy` goes to both as well: the differ reports a new fingerprint as policy
drift in the cycle log, and the policy dispatch handler applies the block on
every successful pull (see
[DispatchHandler](../networking/network-policy.md#dispatchhandler)).
`state_freshness` goes to neither: the reconciler takes it itself right after
every successful pull, before the dispatch handlers run (see
`NodeStateFreshness` below).
`agent_settings` goes to neither as well: the cycle observer hands it to the
agent settings manager at the end of every cycle whose fetch succeeded, after
the state store wrote the pull (see `NodeStateAgentSettings` below and
[Wiring in plexd up](agent-settings.md#wiring)).
`shared_subnets` goes to the differ alone: it reports a changed list as
`shared_subnets` drift, and the WireGuard reconcile handler takes the block
from the desired snapshot (see `NodeStateSharedSubnet` below).
`area` goes to the differ alone as well: it reports a changed block as `area`
drift, and the WireGuard reconcile handler and the Area forwarding reconcile
handler take the block from the desired snapshot (see `NodeStateArea` below).

**SnapshotPeer**

Carries the peer's direct `endpoint`, its `endpoint_candidates` and its
`routed_subnets` but **no** `psk` or `allowed_ips`. plexd derives `AllowedIPs`
locally as `mesh_ip/32` followed by the entries of `routed_subnets` it accepts
that are no shared subnet, then by the shared subnets it routes through the
peer, and then by the prefixes of the Area routes the peer holds (see
[Routed subnets](../networking/wireguard.md#routed-subnets),
[Shared subnets](../networking/wireguard.md#shared-subnets) and
[Area routes](../networking/wireguard.md#area-routes)). plexd
builds the peer's dial order from the candidates on a subnet this node is also
on, then `endpoint` when it is usable, then the remaining candidates, then the
peer's relays (`fallback_endpoints`, or `fallback_endpoint` alone when that list
is absent or empty), and keeps the first entry that completes
a WireGuard handshake (see [Dial order](../networking/wireguard.md#dial-order)
and [Endpoint selection](../networking/wireguard.md#endpoint-selection)).
Unless `wireguard.edge_psk` is `false`, plexd fetches the pairwise edge PSK per
edge from `GET /v1/nodes/{node_id}/peers/{peer_node_id}/psk` (see
[Edge PSK](#edge-psk)).

A direct endpoint or candidate is usable when it parses as an IP address and
port with a non-zero port and no zone, its address (an IPv4-mapped address is
unmapped first) is not unspecified, loopback, multicast or link-local, and it
lies outside the Domain mesh prefix. plexd leaves a refused one out of the
order, logging a refused `endpoint` at Warn and refused candidates at Debug.
plexd does not validate the relays in `fallback_endpoints` or
`fallback_endpoint`, because the contract allows a hostname there. It skips an
empty relay entry and a repeated one, and it does not cap the list. When
`fallback_endpoints` is not empty, the dial order does not use
`fallback_endpoint`, and plexd does not check that the two agree.

| Field              | Type     | JSON Tag                        | Description                   |
|--------------------|----------|---------------------------------|-------------------------------|
| `NodeID`           | `string` | `"node_id"`                     | Peer node ID                  |
| `MeshIP`           | `string` | `"mesh_ip"`                     | Peer mesh IP address          |
| `PublicKey`        | `string` | `"public_key"`                  | Peer WireGuard public key     |
| `Endpoint`         | `string` | `"endpoint,omitempty"`          | Peer's direct WireGuard endpoint as `host:port` (an IPv6 host in brackets), the address it last reported through `PUT /v1/nodes/{node_id}/endpoint`; absent while the peer has no fresh observation |
| `FallbackEndpoint` | `string` | `"fallback_endpoint,omitempty"` | The first entry of `FallbackEndpoints`, and the only relay a control plane that predates the set sends. The dial order uses it only when `FallbackEndpoints` is empty. Absent while the peer has no relay |
| `FallbackEndpoints` | `[]string` | `"fallback_endpoints,omitempty"` | The peer's relays as `host:port` (an IPv6 host in brackets) in dial order, at most 4 by the contract: the relay of the peer's assigned bridge first, then its standby relays. Both nodes of a pair receive the same list for each other, and it never names this node. Absent while the peer has no relay; `null` reads as absent |
| `EndpointCandidates` | `[]string` | `"endpoint_candidates,omitempty"` | The peer's endpoint candidates as `host:port` strings, at most 8: first its peer-observed endpoints, the addresses at which at least two live nodes of the Domain report a direct handshake with it, then its last accepted, unexpired local candidates (`PUT /v1/nodes/{node_id}/endpoint-candidates`) in the order it sent them (see [State](api-endpoints.md#get-v1-nodes-node-id-state)); absent when the peer has none and on every control plane that does not deliver them |
| `RoutedSubnets` | `[]string` | `"routed_subnets,omitempty"` | The IPv4 networks the control plane routes through the peer as CIDRs: the networks behind the site-to-site tunnels of a peer that is a bridge, each once, sorted, a shared site subnet on the entry of its carrier alone. Delivered only to the nodes of the bridge Resource's Project, absent for a peer that routes no network, and never carried by the registration response. plexd adds the entries it accepts to the peer's allowed IPs and routes them through the mesh interface, and skips one that is malformed, overlaps the mesh prefix, lies inside a network of this host's interfaces or repeats an earlier one. An entry that `SharedSubnets` names is taken from that block instead. The differ compares the list in order; absent and `[]` compare equal |

**ReachabilitySnapshot**

The interior of the `reachability` block. `NodeStateSnapshot.Reachability` stays
a `json.RawMessage`: decoding it inside `FetchState` would let a malformed
diagnostic block abort the whole state pull, so the decode happens in the
reachability observer instead.

`State` is a plain string and is **never validated** against the constants below.
The verdict vocabulary belongs to the control plane and grows there —
`never_reported` was added after plexd shipped — so a value this build does not
know is logged verbatim rather than rejected.

| Field             | Type         | JSON Tag                          | Description                                              |
|-------------------|--------------|-----------------------------------|----------------------------------------------------------|
| `State`           | `string`     | `"state"`                         | `ReachabilityHealthy` (`healthy`), `ReachabilityStale` (`stale`), `ReachabilityUnreachable` (`unreachable`), or `ReachabilityNeverReported` (`never_reported`); any other value is carried through |
| `LastHeartbeatAt` | `*time.Time` | `"last_heartbeat_at,omitempty"`   | Absent until the control plane accepts the first heartbeat |
| `ChangedAt`       | `time.Time`  | `"changed_at"`                    | When the verdict last changed; always present            |

**PolicySnapshot**

The single merged policy block. Every rule is an allow and rule order carries no meaning: traffic no rule allows is dropped.

| Field         | Type           | JSON Tag          | Description                                                     |
|---------------|----------------|-------------------|-----------------------------------------------------------------|
| `RevisionID`  | `string`       | `"revision_id"`   | Policy revision identifier                                      |
| `Fingerprint` | `string`       | `"fingerprint"`   | 44-char base64 SHA-256 over the server's canonical rule stream; plexd compares it byte-for-byte and never re-derives it |
| `Rules`       | `[]PolicyRule` | `"rules"`         | Allow rules, in no meaningful order                             |
| `Revisions`   | `[]PolicyRevisionRef` | `"revisions,omitempty"` | The (Policy, revision) pair of every compiled row the block merges, in ascending `policy_id`, the order `Fingerprint` covers. The first pair's `revision_id` equals `RevisionID`. `nil` when the control plane sends none, as one before plexsphere/plexsphere#1059 does. plexd echoes the pairs in its [policy status report](#policy-status) and never parses them |

`func (p *PolicySnapshot) Clone() *PolicySnapshot` returns a deep copy: its `Rules`, each rule's `Ports` and `LegacyAction`, and its `Revisions` share no memory with `p`. A `nil` receiver yields `nil`. The reconciler's stored snapshot copies the block through it, and so does the Enforcer's record of the applied, the received and the rejected block.

**PolicyRevisionRef**

Names one revision of one Policy. Both ids are UUIDs that plexd passes through as strings.

| Field        | Type     | JSON Tag        | Description                    |
|--------------|----------|-----------------|--------------------------------|
| `PolicyID`   | `string` | `"policy_id"`   | The Policy's id                |
| `RevisionID` | `string` | `"revision_id"` | The id of the Policy's revision the block compiled |

**PolicyRule**

Allows the traffic from `SourceCIDR` to `DestinationCIDR` that its protocol and port range match. Both prefixes are IPv4 or both IPv6. `Ports` is present iff `Protocol` is `tcp` or `udp`.

| Field             | Type         | JSON Tag             | Description                              |
|-------------------|--------------|----------------------|------------------------------------------|
| `Protocol`        | `string`     | `"protocol"`         | `tcp`, `udp`, `icmp`, or `any`; `icmp` in an IPv6 rule is ICMPv6 |
| `SourceCIDR`      | `string`     | `"source_cidr"`      | Source prefix, IPv4 or IPv6; `0.0.0.0/0` is every IPv4 address and `::/0` every IPv6 address. An IPv4-mapped IPv6 prefix such as `::ffff:10.0.0.1/128` is invalid |
| `DestinationCIDR` | `string`     | `"destination_cidr"` | Destination prefix, of the source's family |
| `Ports`           | `*PortRange` | `"ports,omitempty"`  | Inclusive destination port range        |
| `Log`             | `bool`       | `"log,omitempty"`    | Asks for the rule's traffic to be logged; absent, `null` and `false` mean the same. plexd logs `policy rule allowed connection` for each connection the rule allows; see [Connection logging](../networking/network-policy.md#connection-logging) |
| `LegacyAction`    | `*string`    | `"action,omitempty"` | The `action` key of the format before plexsphere/plexsphere#1058; `nil` when the key is absent. `allow` reads as an allow, and any other value, `""` included, rejects the revision |

A `log` that is not a boolean, such as `"yes"`, fails the decode of the whole state pull with a `*json.UnmarshalTypeError`, as any mistyped field of the snapshot does, so the pull fails and the previous ruleset stays. The node API's [`GET /v1/policies`](nodeapi.md#get-v1-policies) serves the block plexd applied, as it decoded it, so a rule carries `action` there only when the control plane sent one, and `log` only when it is `true`. See [BuildFirewallRules](../networking/network-policy.md#buildfirewallrules) for how plexd translates the rules.

**PortRange**

A single inclusive destination port range (`from <= to`).

| Field  | Type  | JSON Tag  | Description       |
|--------|-------|-----------|-------------------|
| `From` | `int` | `"from"`  | Range start port  |
| `To`   | `int` | `"to"`    | Range end port    |

**BridgeSnapshot**

Carries the five bridge subtrees. Each child is present-but-nullable; there are
no base fields on the wire. `RelayConfig`, `RelayAssignment`, `RelayPeer`, `UserAccessConfig`,
`UserAccessProvider`, `UserAccessDevice`, `UserAccessRule`, `IngressConfig`,
`IngressRule`, `SiteToSiteConfig`, `SiteToSiteTunnel` and `DesktopRelayConfig`
follow below.

| Field        | Type                | JSON Tag           | Description                     |
|--------------|---------------------|--------------------|---------------------------------|
| `Relay`      | `*RelayConfig`      | `"relay"`          | Relay request: whether this bridge relays, on which UDP port, the peers whose first relay it is, and the Nodes it serves that are no peer of the pull |
| `UserAccess` | `*UserAccessConfig` | `"user_access"`    | User access providers; `null` or absent serves no provider and deletes every provider's key file |
| `Ingress`    | `*IngressConfig`    | `"ingress"`        | Public ingress rules; `null` or absent closes the listener of every rule |
| `SiteToSite` | `*SiteToSiteConfig` | `"site_to_site"`   | Site-to-site tunnels; `null` or absent serves no tunnel and deletes every tunnel's key file |
| `DesktopRelay` | `*DesktopRelayConfig` | `"desktop_relay"` | The host the bridge serves its desktop relay over TLS under, and the ACME account it obtains the host's certificate with. A control plane that predates the relay over TLS, and one whose bridge Resource has no desktop relay host, sends no child; `null` or absent means no relay over TLS. The relay over UDP needs no child |

**RelayConfig**

The `bridge.relay` block, the control plane's `NodeStateBridgeRelay`. A bridge
relays only when both its local `bridge.relay_enabled` and `Enabled` are true;
it then listens on `ListenPort` and forwards among the peers of the same pull
and the Nodes `RelayPeers` lists. In a Domain with Areas the pull's peers are
the bridge's own Area, and `RelayPeers` the Nodes of the other Areas whose
pairs the relay serves. See [NAT Relay](/reference/bridge/nat-relay).

| Field         | Type                | JSON Tag          | Description                                  |
|---------------|---------------------|-------------------|----------------------------------------------|
| `Enabled`     | `bool`              | `"enabled"`       | Whether the control plane asks this bridge to relay |
| `ListenPort`  | `int`               | `"listen_port"`   | UDP port the relay listens on; authoritative |
| `Assignments` | `[]RelayAssignment` | `"assignments"`   | Peers whose first relay is this bridge; a peer that has this bridge only as a standby relay is not listed. Decoded and carried; the relay does not read it |
| `RelayPeers`  | `[]RelayPeer`       | `"relay_peers"`   | The Nodes the relay serves that are no peer of the pull. The relay adds each whose `node_id` no peer and no earlier relay peer carries (see [The Nodes a relay serves](../bridge/nat-relay.md#the-nodes-a-relay-serves)). `nil` for a control plane that predates the member, `[]` when there are none; the reconciler's stored snapshot clones it |

**RelayAssignment**

| Field                  | Type     | JSON Tag                   | Description                              |
|------------------------|----------|----------------------------|------------------------------------------|
| `PeerNodeID`           | `string` | `"peer_node_id"`           | Node ID of a peer whose first relay is this bridge |
| `FallbackEndpoint`     | `string` | `"fallback_endpoint"`      | Host of that peer's first relay          |
| `FallbackEndpointPort` | `int`    | `"fallback_endpoint_port"` | Port of that peer's first relay          |

**RelayPeer**

One entry of `RelayConfig.RelayPeers`: a Node the relay serves that is no peer
of the pull.

| Field       | Type     | JSON Tag       | Description                              |
|-------------|----------|----------------|------------------------------------------|
| `NodeID`    | `string` | `"node_id"`    | The Node's ID                            |
| `PublicKey` | `string` | `"public_key"` | The Node's WireGuard public key, standard base64 of 32 bytes; the relay skips an invalid or repeated key with a Warn, as it skips such a peer |

**UserAccessConfig**

The `bridge.user_access` block, the control plane's `NodeStateBridgeUserAccess`,
which it delivers since
[plexsphere/plexsphere#1108](https://github.com/plexsphere/plexsphere/pull/1108).
A bridge serves its providers when `Enabled` is true and its local configuration
does not opt out with `bridge.user_access_enabled: false`; a bridge that opts
out serves no provider whatever the block says and reports `opted_out` in its
[user access status report](#user-access-status). The block is applied whole,
and a block in the shape before plexsphere/plexsphere#1108 (`interface_name`,
`listen_port`, `peers`) decodes to no providers. See
[User Access Integration](/reference/bridge/user-access-integration).

| Field       | Type                   | JSON Tag      | Description |
|-------------|------------------------|---------------|-------------|
| `Enabled`   | `bool`                 | `"enabled"`   | The control plane's switch, `true` on every block it delivers. A block with `false` serves no provider and keeps the key files of the providers it lists |
| `Providers` | `[]UserAccessProvider` | `"providers"` | Every provider of the bridge Resource, by slug ascending; absent and `null` decode to none |

**UserAccessProvider**

One provider of the block, the control plane's
`NodeStateBridgeUserAccessProvider`. Besides `ID`, `Slug`, `Kind` and `Rules` it
carries the members of its kind and no others. `UserAccessKindWireGuard`,
`UserAccessKindTailscale` and `UserAccessKindNetbird` name the kinds,
`"wireguard"`, `"tailscale"` and `"netbird"`, and a Linux bridge serves all
three. A macOS or Windows bridge serves a `tailscale` or `netbird` provider only
while its `Rules` are `nil` or `policy.enabled` is `false`, and otherwise reports
it `down` with `policy_not_applied` (see
[Device rules on macOS and Windows](../bridge/vpn-providers.md#device-rules-on-macos-and-windows)).

| Field            | Type                 | JSON Tag                       | Description |
|------------------|----------------------|--------------------------------|-------------|
| `ID`             | `string`             | `"id"`                         | Provider id, a UUID; `ValidUserAccessProviderID` checks it |
| `Slug`           | `string`             | `"slug"`                       | Provider name within the bridge Resource |
| `Kind`           | `string`             | `"kind"`                       | `wireguard`, `tailscale` or `netbird` |
| `ListenPort`     | `int`                | `"listen_port,omitempty"`      | UDP port of a `wireguard` provider's interface |
| `AddressPool`    | `string`             | `"address_pool,omitempty"`     | IPv4 network of a `wireguard` provider; its interface takes the first host address with the pool's prefix length |
| `MaxDevices`     | `int`                | `"max_devices,omitempty"`      | The most devices a `wireguard` provider admits; decoded, not enforced |
| `Devices`        | `[]UserAccessDevice` | `"devices,omitempty"`          | The devices a `wireguard` provider admits |
| `AuthSecretName` | `string`             | `"auth_secret_name,omitempty"` | The Secret that holds a `tailscale` or `netbird` provider's join key |
| `Rules`          | `[]UserAccessRule`   | `"rules,omitzero"`             | What the provider's devices may reach in the mesh, the bridge's own mesh address included. An empty list allows them nothing. `nil`, which an absent member and `null` decode to, comes from a control plane that predates device rules, and the bridge forwards the provider's traffic unfiltered. `omitzero` keeps the two apart in the [stored state](reconciliation.md#stored-state) |

**UserAccessDevice**

One device of a `wireguard` provider, the control plane's
`NodeStateBridgeUserAccessDevice`: a WireGuard peer of the provider's interface.

| Field       | Type     | JSON Tag       | Description |
|-------------|----------|----------------|-------------|
| `ID`        | `string` | `"id"`         | Device id |
| `Slug`      | `string` | `"slug"`       | Device name within the provider |
| `PublicKey` | `string` | `"public_key"` | The device's WireGuard public key, standard base64 |
| `Address`   | `string` | `"address"`    | The device's IPv4 address in the pool, its one allowed IP as a `/32` |

**UserAccessRule**

One device rule of a provider, the control plane's
`NodeStateBridgeUserAccessRule`, which it compiles from the Policies and
delivers since
[plexsphere/plexsphere#1174](https://github.com/plexsphere/plexsphere/issues/1174).
Every rule is an allow, and rule order carries no meaning. Replies aside, the
bridge drops what a device sends into the mesh, or to the bridge's own mesh
address, when no rule allows it. `Ports` is present iff `Protocol` is `tcp` or
`udp`. plexd refuses the whole list for one rule it cannot translate, and the
provider then reads `down` with `policy_not_applied`. See
[Policy and Device Traffic](../bridge/user-access-integration.md#policy-and-device-traffic).

| Field             | Type         | JSON Tag                | Description |
|-------------------|--------------|-------------------------|-------------|
| `DeviceID`        | `string`     | `"device_id,omitempty"` | The `ID` of the entry of `Devices` the rule covers. Absent, the rule covers every device of the provider. A rule for a device the bridge does not serve matches no packet |
| `Protocol`        | `string`     | `"protocol"`            | `tcp`, `udp`, `icmp` or `any` |
| `DestinationCIDR` | `string`     | `"destination_cidr"`    | The prefix the devices may reach: a Node's mesh address, the bridge's own included, the Domain mesh CIDR, or a network behind a Node |
| `Ports`           | `*PortRange` | `"ports,omitempty"`     | Inclusive destination port range, within 1 to 65535 |
| `Log`             | `bool`       | `"log,omitempty"`       | Asks for the rule's traffic to be logged. plexd logs `device rule allowed connection` for each connection the rule allows; see [Connection logging](../networking/network-policy.md#connection-logging) |

`ValidUserAccessProviderID(s string) bool` applies the check of
`ValidIngressRuleID`: a UUID in canonical form, in either case, other than the
zero UUID, the id the control plane accepts in a user access status report.

**IngressConfig**

The `bridge.ingress` block, the control plane's `NodeStateBridgeIngress`. A
bridge serves its rules when `Enabled` is true and its local configuration does
not opt out with `bridge.ingress_enabled: false`; a bridge that opts out opens
no listener for a rule whatever the block says and reports `opted_out` in its
[ingress status report](#ingress-status). The desktop relay's TLS port is not a
rule's: on a bridge that serves the desktop relay, a `DesktopRelayConfig` opens
it whatever this block says. The block is
applied whole. See [Public Ingress](/reference/bridge/public-ingress#activation).

| Field     | Type            | JSON Tag           | Description                                |
|-----------|-----------------|--------------------|--------------------------------------------|
| `Enabled` | `bool`          | `"enabled"`        | The control plane's switch, `true` on every block it delivers. A block without the member decodes to `false`, and a block with `false` opens no listener for a rule. No `omitempty`: a zero `IngressConfig` marshals with `"enabled":false` |
| `Rules`   | `[]IngressRule` | `"rules"`          | Every rule of the bridge Resource, by slug ascending |
| `ACME`    | `*IngressACME`  | `"acme,omitempty"` | The ACME account the block's `acme` rules share, the control plane's `NodeStateBridgeIngressACME`; present exactly when a rule has mode `acme`, nil otherwise |

**IngressACME**

The ACME account of a bridge's `acme` rules and of its desktop relay's host. A
bridge accepts only an absolute https `DirectoryURL`, and only one its local
`bridge.acme_directory_urls` lists when that list is not empty. See
[ACME and SNI Routing](/reference/bridge/acme-sni).

| Field          | Type     | JSON Tag                    | Description                                  |
|----------------|----------|-----------------------------|----------------------------------------------|
| `DirectoryURL` | `string` | `"directory_url"`           | ACME directory (RFC 8555) the bridge registers its account at |
| `ContactEmail` | `string` | `"contact_email,omitempty"` | Contact the account registers with; empty for none |

**IngressRule**

One rule of the block, the control plane's `NodeStateBridgeIngressRule`.
`IngressProtocolTCP` (`"tcp"`) and `IngressProtocolUDP` (`"udp"`) name its
protocols: a `tcp` rule forwards the connections that reach its listen port,
and a `udp` rule the datagrams. `IngressModePassthrough`, `IngressModeTerminate`
and `IngressModeACME` name its modes, and a bridge serves all three: a
`terminate` rule ends TLS with the certificate of the Secret
`CertificateSecretName` names, and an `acme` rule with a certificate the bridge
obtains from the account of the block's `ACME` member. A `udp` rule is a
`passthrough` rule without `SNIHost`. See
[Forwarding Datagrams](/reference/bridge/public-ingress#forwarding-datagrams).
A `terminate` or `acme` rule may carry `Conditions`; rules with conditions
share one listen port and SNI host, and the bridge hands each request to one of
them. See [Routing a Request](/reference/bridge/public-ingress#routing-a-request).
A rule names one to eight `Targets`, over which the bridge spreads its
connections, requests or client flows by round robin. See
[Several Targets](/reference/bridge/public-ingress#several-targets).
A `terminate` or `acme` rule may carry `ClientAuth`; the bridge then completes
the TLS handshake only with a client whose certificate chains to one of the
rule's client authorities. See
[Client Certificates](/reference/bridge/public-ingress#client-certificates).

| Field           | Type     | JSON Tag                 | Description                                  |
|-----------------|----------|--------------------------|----------------------------------------------|
| `ID`            | `string` | `"id"`                   | Rule id                                      |
| `Slug`          | `string` | `"slug"`                 | Rule name within the bridge Resource         |
| `Protocol`      | `string` | `"protocol,omitempty"`   | `tcp` or `udp`. A rule of a control plane older than [plexsphere/plexsphere#1110](https://github.com/plexsphere/plexsphere/pull/1110) carries none and decodes to `""`, which a bridge serves as `tcp` |
| `ListenPort`    | `int`    | `"listen_port"`          | Public port, 1 to 65535, TCP or UDP by `Protocol` |
| `Mode`          | `string` | `"mode"`                 | `passthrough`, `terminate` or `acme`         |
| `SNIHost`       | `string` | `"sni_host,omitempty"`   | Server name the rule matches, exact or `*.` plus a suffix; empty for the only rule on its port |
| `Targets`       | `[]IngressTarget` | `"targets,omitempty"` | The rule's targets, one to eight, in round-robin order, as a control plane since [plexsphere/plexsphere#1120](https://github.com/plexsphere/plexsphere/pull/1120) sends them. A rule of an earlier control plane carries none and marshals without the key; an absent, `null` or empty member decodes to an empty `Targets` |
| `TargetNodeID`  | `string` | `"target_node_id"`       | Deprecated: the first target's node; not dialed. A bridge reads `TargetNodeID`, `TargetAddress` and `TargetPort` only when `Targets` is empty, as a control plane before [plexsphere/plexsphere#1120](https://github.com/plexsphere/plexsphere/pull/1120) sends a rule |
| `TargetAddress` | `string` | `"target_address"`       | Deprecated: the first target's mesh address, IPv4 or IPv6, without brackets |
| `TargetPort`    | `int`    | `"target_port"`          | Deprecated: the port dialed on the first target, 1 to 65535 |
| `CertificateSecretName` | `string` | `"certificate_secret_name,omitempty"` | Secret of the bridge's Project that holds a `terminate` rule's certificate chain and key, one PEM document; empty on every other mode. The bridge fetches it in the version the pull's `secrets` block lists. See [Certificates from the Secret Store](/reference/bridge/public-ingress#certificates-from-the-secret-store) |
| `Conditions` | `IngressConditions` | `"conditions,omitzero"` | The request conditions of a `terminate` or `acme` rule. A rule without conditions marshals without the key, and an absent, `null` or empty member, or one with an empty `headers` list, decodes to a rule without conditions |
| `StripPathPrefix` | `bool` | `"strip_path_prefix,omitempty"` | The bridge removes the matched path prefix from the front of the path the target receives. Only a rule whose path prefix is present and not `/` carries it |
| `ClientAuth` | `*IngressClientAuth` | `"client_auth,omitempty"` | The client certificate requirement of a `terminate` or `acme` rule, as a control plane since [plexsphere/plexsphere#1121](https://github.com/plexsphere/plexsphere/pull/1121) sends it. A pointer, because presence is the requirement: an absent member and `null` decode to nil, which marshals without the key, and `{}` and `{"ca_bundle": ""}` decode to a value with an empty bundle, which the bridge cannot build its authorities from (`client_ca_invalid`) |

The `Conditions.Headers` and `Targets` slices rule out `==` on two rules, so
the compiler refuses it. `Equal(o IngressRule) bool` compares two rules with
`reflect.DeepEqual` and treats a nil and an empty `Conditions.Headers` as
equal, and a nil and an empty `Targets`; the order of the headers and of the
targets counts. `reflect.DeepEqual` follows the `ClientAuth` pointer: a nil and
a non-nil `ClientAuth` differ, and two bundles compare by their text, so a
bundle that differs in one byte or in the order of its blocks makes another
rule. The bridge calls it to tell an unchanged rule from a changed one.

**IngressClientAuth**

The client certificate requirement of an ingress rule, the control plane's
`BridgeIngressRuleClientAuthBundle`.

| Field      | Type     | JSON Tag      | Description |
|------------|----------|---------------|-------------|
| `CABundle` | `string` | `"ca_bundle"` | The rule's client authorities: 1 to 8 CA certificates as PEM `CERTIFICATE` blocks, each without headers, as the control plane stores them. The bridge holds them in memory and logs no byte of them |

**IngressTarget**

One target of an ingress rule, the control plane's
`NodeStateBridgeIngressRuleTarget`: a target node, its mesh address and a port
on it. The control plane sends no two targets of a rule with the same `NodeID`
and `Port`, while one node may appear with several ports.

| Field     | Type     | JSON Tag    | Description |
|-----------|----------|-------------|-------------|
| `NodeID`  | `string` | `"node_id"` | Target node; not dialed |
| `Address` | `string` | `"address"` | Target node's mesh address, IPv4 or IPv6, without brackets |
| `Port`    | `int`    | `"port"`    | Port dialed on the target, 1 to 65535 |

**IngressConditions**

The request conditions of an ingress rule, the control plane's
`NodeStateBridgeIngressConditions`: a path prefix and up to 8 header
conditions, all of which a request must match. `IsZero() bool` reports a rule
without conditions, one with no path prefix and no header; `encoding/json`
calls it for `omitzero`.

| Field        | Type                       | JSON Tag                  | Description |
|--------------|----------------------------|---------------------------|-------------|
| `PathPrefix` | `string`                   | `"path_prefix,omitempty"` | A path the request path equals or continues with `/` after; empty and `/` match every path |
| `Headers`    | `[]IngressHeaderCondition` | `"headers,omitempty"`     | The header conditions, in name order |

**IngressHeaderCondition**

One header condition: the request carries a field of `Name` with exactly
`Value`.

| Field   | Type     | JSON Tag  | Description |
|---------|----------|-----------|-------------|
| `Name`  | `string` | `"name"`  | The field name, a lowercase RFC 9110 token of 1 to 64 characters, never `host` |
| `Value` | `string` | `"value"` | The value, 1 to 256 printable ASCII characters without a leading or trailing space, compared with case |

**SiteToSiteConfig**

The `bridge.site_to_site` block, the control plane's `NodeStateBridgeSiteToSite`,
which it delivers since
[plexsphere/plexsphere#1109](https://github.com/plexsphere/plexsphere/pull/1109).
A bridge serves its tunnels when `Enabled` is true and its local configuration
does not opt out with `bridge.site_to_site_enabled: false`; a bridge that opts
out serves no tunnel whatever the block says and reports `opted_out` in its
[site-to-site status report](#site-to-site-status). The block is applied whole:
a tunnel a later pull no longer lists is torn down. A block in the shape before
plexsphere/plexsphere#1107 decodes to tunnels without an id, which a bridge
neither serves nor reports. See
[Site-to-Site VPN](/reference/bridge/site-to-site-vpn).

| Field     | Type                 | JSON Tag    | Description |
|-----------|----------------------|-------------|-------------|
| `Enabled` | `bool`               | `"enabled"` | The control plane's switch, `true` on every block it delivers. A block with `false` serves no tunnel and keeps the key files of the tunnels it lists |
| `Tunnels` | `[]SiteToSiteTunnel` | `"tunnels"` | Every tunnel of the bridge Resource, by slug ascending; absent and `null` decode to none |

**SiteToSiteTunnel**

One tunnel of the block, the control plane's
`NodeStateBridgeSiteToSiteTunnel`. Every tunnel carries `ID`, `Slug`, `Kind`,
`RemoteHost`, `RemotePort` and `AllowedSubnets`; the other members follow from
its kind. `SiteToSiteKindWireGuard`, `SiteToSiteKindIPsec` and
`SiteToSiteKindOpenVPN` name the kinds, `"wireguard"`, `"ipsec"` and
`"openvpn"`, and a Linux bridge serves all three. No member is a private key or
the value of a Secret.

| Field             | Type       | JSON Tag                        | Description |
|-------------------|------------|---------------------------------|-------------|
| `ID`              | `string`   | `"id"`                          | Tunnel id, a UUID; `ValidSiteToSiteTunnelID` checks it |
| `Slug`            | `string`   | `"slug"`                        | Tunnel name within the bridge Resource |
| `Kind`            | `string`   | `"kind"`                        | `wireguard`, `ipsec` or `openvpn` |
| `RemoteHost`      | `string`   | `"remote_host"`                 | The remote site's host name of at most 253 characters, or its IP address |
| `RemotePort`      | `int`      | `"remote_port"`                 | The remote site's port, 1 to 65535 |
| `AllowedSubnets`  | `[]string` | `"allowed_subnets"`             | The 1 to 64 networks behind the remote site, in CIDR notation and in the order the operator wrote them |
| `ListenPort`      | `int`      | `"listen_port,omitempty"`       | UDP port of a `wireguard` tunnel's interface |
| `RemotePublicKey` | `string`   | `"remote_public_key,omitempty"` | The remote site's WireGuard public key of a `wireguard` tunnel, 44 characters of standard base64 that decode to 32 bytes |
| `AuthSecretName`  | `string`   | `"auth_secret_name,omitempty"`  | The Secret that holds the tunnel's key as plain text: the preshared key of a `wireguard` tunnel, absent when it uses none, the IKE pre-shared key of an `ipsec` tunnel, or the static key of an `openvpn` tunnel |

`ValidSiteToSiteTunnelID(s string) bool` applies the check of
`ValidUserAccessProviderID`: a UUID in canonical form, in either case, other
than the zero UUID, the id the control plane accepts in a site-to-site status
report.

**DesktopRelayConfig**

The `bridge.desktop_relay` block, the control plane's
`NodeStateBridgeDesktopRelay`: the host a bridge serves its desktop relay over
TLS under. A bridge claims the host on the ingress listener of its
`bridge.desktop_relay_tls_port` unless its local configuration opts out with
`bridge.desktop_relay_enabled: false`, and reports the relay over TLS in the
`tls` member of its [desktop relay status report](#desktop-relay-status). See
[The Relay over TLS](../bridge/desktop-relay.md#the-relay-over-tls).

| Field  | Type           | JSON Tag           | Description |
|--------|----------------|--------------------|-------------|
| `Host` | `string`       | `"host"`           | An exact DNS host name of at most 253 characters, in lowercase and never a wildcard. A host of one label is not claimed and logs a Warn, and the report's `tls` member names it with `certificate_not_ready` and `acme_not_issued` |
| `ACME` | `*IngressACME` | `"acme,omitempty"` | The bridge's one ACME account, the account its `acme` ingress rules use and equal to `IngressConfig.ACME` when both are present; nil when no directory resolves, and the bridge then reports the certificate not ready |

**NodeStateBlock**

A three-bucket state block. Each bucket is a required array (never `null` when the
block is populated), with entries ordered by key ascending.

| Field      | Type          | JSON Tag     | Description        |
|------------|---------------|--------------|--------------------|
| `Metadata` | `[]StateEntry`| `"metadata"` | Metadata entries   |
| `Data`     | `[]StateEntry`| `"data"`     | Data entries       |
| `Reports`  | `[]StateEntry`| `"reports"`  | Report entries     |

**StateEntry**

`Value` is an opaque string; `WorkloadTag` is absent/empty when the entry is
unattributed.

| Field         | Type     | JSON Tag                    | Description             |
|---------------|----------|-----------------------------|-------------------------|
| `Key`         | `string` | `"key"`                     | Entry key               |
| `Value`       | `string` | `"value"`                   | Opaque string value     |
| `WorkloadTag` | `string` | `"workload_tag,omitempty"`  | Owning workload, if any |

**NodeStateSigningKey**

The interior of the `signing_key` block: the Domain signing key as the "Domain
signing key" section of plexsphere's agent contract
(`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere)
describes it, in the encodings `POST /v1/register` uses for `signing_key_id` and
`signing_public_key`. plexd installs the key every successful pull carries into
the verifier that checks event envelopes and the tokens of ssh and desktop
sessions (a key whose id or bytes differ from the current pair replaces it and
drops any rotation grace entry), and writes a key that differs from the
persisted pair to the `signing_public_key` file and `identity.json`, so a
restart starts from it.
Under `SetPullVerification`, which `plexd up` calls, a pull with a signature is
successful only once `FetchState` walked its
`KeyChanges` from the key the verifier holds and verified the pull under the
key it reached (see [Signed Pull](control-plane-client.md#signed-pull)).

| Field       | Type     | JSON Tag       | Description                                         |
|-------------|----------|----------------|-----------------------------------------------------|
| `KeyID`     | `string` | `"key_id"`     | Id the key signs under; plexd rejects an empty one  |
| `PublicKey` | `string` | `"public_key"` | 32-byte Ed25519 public key in standard base64; plexd rejects any other length |
| `KeyChanges` | `[]Envelope` | `"key_changes"` | The key change statements that lead to this key, oldest first: signed envelopes of type `signing_key_change` (`EventTypeSigningKeyChange`) in which the outgoing key names the incoming one in a `SigningKeyChangePayload`. The control plane sends `[]` when there are none, and at most 16. plexd walks them from the key it holds (see [Key changes](event-verification.md#key-changes)) |

The struct holds a slice, so it cannot be compared with `==`. The signing-key
dispatch handler compares two keys by `KeyID` and `PublicKey` alone: the
statements are how a pull proves the key, not the key.

**NodeStateSecret**

One entry of the `secrets` block: a Secret the node may read, as the "Secret
inventory" section of plexsphere's agent contract
(`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere)
describes it. The entry carries the Secret's name and current version, never its
value; plexd fetches the value from `GET /v1/nodes/{node_id}/secrets/{key}` (see
[Secrets](#secrets)). The node API's `SecretIndexDispatchHandler` maps `Name`
onto `SecretRef.Key`, keeps `Version`, and keeps the pull order. It drops an
entry whose name is outside the grammar, whose version is below 1, or whose name
an earlier kept entry already has, and logs each dropped entry at Warn as
`secret inventory entry dropped`, once until the set of dropped entries changes.

| Field     | Type     | JSON Tag    | Description                                         |
|-----------|----------|-------------|-----------------------------------------------------|
| `Name`    | `string` | `"name"`    | The Secret's name, matching `^[a-z][a-z0-9_-]{0,62}$`; becomes `SecretRef.Key` in the node API's secret index |
| `Version` | `int`    | `"version"` | The Secret's current version, at least 1            |

**NodeStateHook**

One entry of the `hooks` block: a published hook version a rollout assigns the
node, as the "Published hooks" section of plexsphere's agent contract
(`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere)
describes it. The entry never carries the script; plexd fetches each version it
has not installed from
[`GET /v1/nodes/{node_id}/hooks/{name}/versions/{version}`](#published-hooks).
`actions.RolloutInstaller` drops an entry whose name is outside the grammar,
whose version is below 1, or whose name an earlier entry already has, and logs
each dropped entry at Warn as `actions: rollout: entry dropped`, once until the
set of dropped entries changes. It reports an entry whose checksum is not 32
bytes of standard base64 as `verification_failed` and fetches nothing for it.
See [Rolled-out Hooks](../actions/remote-actions-hooks.md#rolled-out-hooks).

| Field      | Type     | JSON Tag     | Description                                         |
|------------|----------|--------------|-----------------------------------------------------|
| `Name`     | `string` | `"name"`     | The hook's name, matching `^[a-z0-9][a-z0-9_-]{0,62}$`, so it never carries a dot and never shares a name with a built-in action |
| `Version`  | `int`    | `"version"`  | The published version, at least 1                   |
| `Checksum` | `string` | `"checksum"` | SHA-256 of the version's script: 32 bytes, standard-padded base64, the encoding of `DeclaredHook.Checksum`. The installed hook is pinned to it |

**NodeStateDNS**

The interior of the `dns` block: the mesh DNS names of the node's Domain, the
DNS records the Domain and its Projects define, and the DNS forwarding setting
that applies to the node, as the
"Mesh DNS names" section of plexsphere's agent contract
(`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere)
describes it. The control plane sends every name in lower case without a
trailing dot, and an empty list as `[]`. `meshdns.BuildRecords` validates every
entry and skips the ones that break a rule, such as a zone under `arpa`, `local`
or `localhost`, a host outside every accepted zone, or a repeated `fqdn`. It
skips a record whose `type` is not one of the six, whose `fqdn` is not a valid
name, lies under no accepted zone or is a host's `fqdn`, whose data breaks the
rule of its type, which shares its name with a CNAME, or which repeats an
earlier record. `meshdns.BuildForwarding` checks the `forwarding` member the
same way and skips a forward zone that is no valid name, is reserved, lies
under an accepted zone or reverse zone, repeats an earlier forward zone or has
no usable resolver, and a resolver that is no IP address, is no address plexd
forwards to, is the resolver's own listen address or repeats an earlier one.
The manager logs them at Warn as
`mesh dns skipped invalid entries`, with the count and the first five
sentences. See
[Mesh DNS](../networking/mesh-dns.md#records) and
[Forward Zones and Resolvers](../networking/mesh-dns.md#forward-zones-and-resolvers).

| Field          | Type                 | JSON Tag          | Description                                         |
|----------------|----------------------|-------------------|-----------------------------------------------------|
| `SearchDomain` | `string`             | `"search_domain"` | The zone of the node's own Project, which bare host names resolve under. Kept only when it is an accepted zone |
| `Zones`        | `[]string`           | `"zones"`         | The Domain's default domain and every Project zone, ascending |
| `Hosts`        | `[]NodeStateDNSHost` | `"hosts"`         | Every node of the Domain, the pulling node included, ordered by `fqdn` |
| `Records`      | `[]NodeStateDNSRecord` | `"records"`     | The DNS records of the Domain and of every Project, ordered by `fqdn`, then by `type`. A `nil` value (the wire's `null`, or a key a control plane that predates records never wrote) means the Domain has no records: the block is the full set, so it is no signal to keep the records held |
| `ReverseZones` | `[]string`           | `"reverse_zones"` | The `in-addr.arpa` or `ip6.arpa` zones that cover the Domain's mesh CIDR and nothing wider |
| `Forwarding`   | `*NodeStateDNSForwarding` | `"forwarding,omitempty"` | The DNS forwarding setting that applies to the pulling node. A pointer, because the member is the full setting and its absence says something else: a `nil` value (the wire's `null`, or a key a control plane that predates forwarding never wrote) means the control plane did not say this time, and the node keeps the forwarding it holds. Two empty lists end it. `omitempty` lets the mock control plane, which marshals this type, serve a block without the member |

**NodeStateDNSForwarding**

The `forwarding` member of the `dns` block, as the "Mesh DNS names" section of
plexsphere's agent contract describes it: the Project's setting when the node's
Project holds one, otherwise its Domain's, otherwise two empty lists. A resolver
is an IPv4 or IPv6 address in text form, asked in list order on port 53 over
plain DNS. A `nil` list (the wire's `null`, or a missing key) is an empty one.
See [Forwarding](../networking/mesh-dns.md#forwarding).

| Field          | Type                        | JSON Tag          | Description                                         |
|----------------|-----------------------------|-------------------|-----------------------------------------------------|
| `ForwardZones` | `[]NodeStateDNSForwardZone` | `"forward_zones"` | The forward zones, ascending by `zone`, each with 1 to 3 resolvers |
| `CatchAll`     | `[]string`                  | `"catch_all"`     | 0 to 3 resolvers, which answer every name outside the mesh zones, the reverse zones and the forward zones. With an accepted one, plexd on Linux makes the mesh interface the host's default DNS route |

**NodeStateDNSForwardZone**

One entry of the `forward_zones` list: a zone outside the mesh and the resolvers
that answer the names under it, as the "Mesh DNS names" section of plexsphere's
agent contract describes it.

| Field       | Type       | JSON Tag      | Description                                         |
|-------------|------------|---------------|-----------------------------------------------------|
| `Zone`      | `string`   | `"zone"`      | The zone, in lower case without a trailing dot. A label may carry `_`, as in `_msdcs.corp.example.com`. A zone that equals an accepted zone or reverse zone of the block, or lies under one, is skipped |
| `Resolvers` | `[]string` | `"resolvers"` | The resolvers of the zone, in the order they are asked |

**NodeStateDNSHost**

One entry of the `hosts` list: a node of the Domain, as the "Mesh DNS names"
section of plexsphere's agent contract describes it.

| Field    | Type     | JSON Tag    | Description                                         |
|----------|----------|-------------|-----------------------------------------------------|
| `NodeID` | `string` | `"node_id"` | The node's id. Carried, never answered              |
| `FQDN`   | `string` | `"fqdn"`    | The node's fully qualified name, at least one label below one of `zones` |
| `MeshIP` | `string` | `"mesh_ip"` | The node's mesh IP, IPv4 or IPv6 by the family of the Domain's mesh CIDR. The `A` or `AAAA` answer for `fqdn`. Its reverse name answers `PTR` with `fqdn` when it lies under one of `reverse_zones` |

**NodeStateDNSRecord**

One entry of the `records` list: a DNS record the Domain or one of its Projects
defines, as the "Mesh DNS names" section of plexsphere's agent contract
describes it. An entry carries `fqdn`, `type` and the data members of its type,
and no other member. The three numbers are `*int`, so a `priority` or `weight`
of `0` is sent as `0`, and a member the type does not take stays absent when
the mock control plane marshals the type. They are `int` rather than `uint16`,
so a number out of range costs only its record, which the resolver skips, and
not the decode of the whole snapshot. The resolver ignores a member the
record's type does not take.

| Field      | Type       | JSON Tag                | Description                                         |
|------------|------------|-------------------------|-----------------------------------------------------|
| `FQDN`     | `string`   | `"fqdn"`                | The record's fully qualified name: one of `zones` or a name under one, and never a host's `fqdn`. A label may carry `_`, as in `_postgres._tcp.openstack.lab.internal` |
| `Type`     | `string`   | `"type"`                | `A`, `AAAA`, `CNAME`, `TXT`, `SRV` or `MX`, in upper case |
| `Address`  | `string`   | `"address,omitempty"`   | `A` and `AAAA`: the IPv4 or the IPv6 address. An IPv4-mapped IPv6 address is neither |
| `Target`   | `string`   | `"target,omitempty"`    | `CNAME`, `SRV` and `MX`: the name the record points at, inside or outside the mesh zones |
| `Priority` | `*int`     | `"priority,omitempty"`  | `SRV` and `MX`: 0 to 65535. The preference of an `MX` |
| `Weight`   | `*int`     | `"weight,omitempty"`    | `SRV`: 0 to 65535 |
| `Port`     | `*int`     | `"port,omitempty"`      | `SRV`: 0 to 65535 |
| `Text`     | `[]string` | `"text,omitempty"`      | `TXT`: at least one string, each of at most 255 bytes, answered in order |

**NodeStateFailureDetection**

The interior of the `failure_detection` block: the Domain's failure-detection
time, as the "Failure detection" section of plexsphere's agent contract
(`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere)
describes it. The envelope carries the block raw, and
`wireguard.FailureDetectionDispatchHandler` decodes it on every successful
pull. A `null` block keeps the value the node holds and logs nothing. A block
`json.Unmarshal` refuses, such as a string or a `detect_after_seconds` of
`15.5` or `"15"`, keeps it too and is logged at Warn as
`wireguard: failure detection block malformed`, once until a block decodes
again. A value of zero or less changes nothing. The handler clamps a positive
value to 5 to 180 s (`wireguard.MinFailureDetection` and
`wireguard.MaxFailureDetection`) and hands it to `Manager.SetFailureDetection`.
A value outside 5 to 180 is logged at Warn as
`wireguard: failure detection time out of range`, once until a block carries
another value. See
[Failure detection time](../networking/wireguard.md#failure-detection-time).

| Field                | Type    | JSON Tag                 | Description                                         |
|----------------------|---------|--------------------------|-----------------------------------------------------|
| `DetectAfterSeconds` | `int64` | `"detect_after_seconds"` | How long a relayed peer may stay silent before plexd dials the next relay of its set: a whole number of seconds from 5 to 180, and 15 for a Domain that never set it. `int64` rather than `int`, so a value out of range decodes on a 32-bit build too and is clamped rather than refused as malformed. A block without the member, `{}`, reads as 0 and changes nothing |

**NodeStateFreshness**

The interior of the `state_freshness` block: the longest time, counted from the
node's last successful pull, the node acts on the desired state it holds. A
node whose last successful pull is older withdraws its peers, its policy and
its bridge block, releases its Area routes and stops forwarding between peers,
and does not restore a stored state that old at start. The
envelope carries the block raw, and the reconciler decodes it right after every
successful pull, before the dispatch handlers run. A `null` block keeps the
limit the node holds and logs nothing. A block `json.Unmarshal` refuses, such
as a string or a fraction, keeps it too and is logged at Warn as
`state freshness block malformed`, once until a block decodes again. A value
below 1 keeps it and is logged at Warn as `state freshness limit out of range`,
once per run of the same value. The reconciler applies at most ten years and
at least three `reconcile.interval`s. See
[State freshness](reconciliation.md#state-freshness).

| Field           | Type     | JSON Tag            | Description                                         |
|-----------------|----------|---------------------|-----------------------------------------------------|
| `MaxAgeSeconds` | `*int64` | `"max_age_seconds"` | The maximum age in whole seconds, 1 or more. A pointer, so that a block without the member or with `null`, which removes the limit, stays distinguishable from 0, which is out of range. `int64` rather than `int`, so a value out of range decodes on a 32-bit build too |

**NodeStateAgentSettings**

The interior of the `agent_settings` block, by its name in the agent
contract. plexd has no Go type for it: `AgentSettings` carries it raw, and the
agent settings manager (`internal/agentsettings`) decodes each member on its
own at the end of every cycle whose fetch succeeded. A block that is not a JSON
object, or whose `revision` does not match `^[0-9a-f]{64}$`, is ignored whole
and logs `agent settings block ignored` at Warn, once until a block decodes. A
member outside the eight keys is ignored, and a member that is `null` counts as
absent. A member that breaks its rule makes its key `invalid` with the detail
below and changes nothing; a value of another JSON type gives the same detail.
See [Agent Settings](agent-settings.md#applying).

| Member | Key | Value plexd uses | Detail of an `invalid` value |
|---|---|---|---|
| `revision` | none | 64 lowercase hex characters; required | The block is ignored whole |
| `log_level` | `log_level` | `debug`, `info`, `warn` or `error` | `not a log level` |
| `heartbeat_interval_seconds` | `heartbeat_interval` | A JSON integer from 10 to 3600; a fraction or an exponent is refused | `not 10 to 3600 whole seconds` |
| `reconcile_interval_seconds` | `reconcile_interval` | A JSON integer from 10 to 1200 | `not 10 to 1200 whole seconds` |
| `proxy` | `proxy` | An object with the string `url` and the optional strings `ca_bundle` and `password_id`, a `null` one counting as absent; other members are ignored. The URL and the bundle then pass `CheckProxy` | `not a proxy object`; `password_id is not a lowercase UUID`; or the message of `CheckProxy` (see [A proxy set while the client runs](control-plane-client.md#setproxy)) |
| `uplink_choice` | `uplink_choice` | 1 to 16 distinct lowercase UUIDs | `not 1 to 16 distinct node ids` |
| `discovery_enabled` | `discovery_enabled` | `true` or `false`; `true` only on a client whose `DiscoveryPossible()` holds | `not a boolean`; `discovery needs an https base_url and certificate verification` |
| `stun_servers` | `stun_servers` | 1 to 8 distinct STUN servers in the canonical `host:port` form the control plane's `ParseAgentStunServer` returns unchanged, each at most 261 bytes, at most 1024 bytes joined by commas (see [The rule of each member](agent-settings.md#member-rules)) | `not 1 to 8 distinct host:port servers` |
| `ntp_servers` | `ntp_servers` | 1 to 8 distinct NTP servers in the form the control plane's `ParseAgentNtpServer` returns unchanged, a lowercase DNS name or an IP address in its canonical text, without a port, brackets or a zone, each at most 253 bytes, at most 1024 bytes joined by commas (see [The rule of each member](agent-settings.md#member-rules)) | `not 1 to 8 distinct NTP server names or addresses` |

**NodeStatePlexdRelease**

The interior of the `plexd_release` block, as the "plexd release" section of
plexsphere's [agent contract at `f87b3355`](https://github.com/plexsphere/plexsphere/blob/f87b3355e8e577c112a7c14ebf06140a605191ab/docs/reference/api/plexd-agent-contract.md#plexd-release)
describes it: the plexd release the control plane pins and the mirror that
serves it. A platform's binary is at `DownloadURL + "/" + platform`, and its
Sigstore bundle at that URL plus `.sigstore.json`. `upgrade.DecodeRelease`
checks the block before plexd uses it (see
[service.upgrade](../actions/remote-actions-hooks.md#service-upgrade)).

| Field         | Type                      | JSON Tag         | Description |
|---------------|---------------------------|------------------|-------------|
| `Version`     | `string`                  | `"version"`      | The pinned release, such as `v0.46.0`; not empty. A dispatched version matches it with or without a leading `v` |
| `DownloadURL` | `string`                  | `"download_url"` | The mirror's base URL: absolute, `http` or `https`, with a host, without user info and without a trailing `/` |
| `Checksums`   | `[]PlexdPlatformChecksum` | `"checksums"`    | The SHA-256 of each platform's binary, each platform listed once |

**PlexdPlatformChecksum**

| Field      | Type     | JSON Tag     | Description |
|------------|----------|--------------|-------------|
| `Platform` | `string` | `"platform"` | A platform such as `linux-amd64`; not empty |
| `SHA256`   | `string` | `"sha256"`   | The SHA-256 of the platform's binary, 64 lowercase hex digits |

**NodeStateTimeServer**

The interior of the `time_server` member, as the "Time servers" section of
plexsphere's [agent contract at `b6d56881`](https://github.com/plexsphere/plexsphere/blob/b6d5688149a6f30e55ad1a9b346ac5263cf0a47c/docs/reference/api/plexd-agent-contract.md#time-servers)
describes it: whether an operator marked the node as a time server, whose plexd
answers the time queries of other machines. `timeserver.DispatchHandler` decodes
it on every successful pull. A `null` member keeps the mark the node holds and
logs nothing. A member that does not decode, such as a string, or that has no
`serve` keeps it too and is logged at Warn as
`time server: invalid time_server block, keeping the mark held`, once until one
decodes. The state store writes the mark to disk as this type too, so it
outlives a restart (see
[The time server mark at start](reconciliation.md#the-time-server-mark-at-start)).
See [Time Server](../networking/time-server.md).

| Field   | Type    | JSON Tag  | Description |
|---------|---------|-----------|-------------|
| `Serve` | `*bool` | `"serve"` | `true` while the node is marked, `false` otherwise. A pointer, so that a member without it, which keeps the mark held, stays distinguishable from `false` |

**NodeStateSharedSubnet**

One entry of the `shared_subnets` block: a shared site subnet, a subnet that
tunnels on two or more bridge Resources of the node's Project list, with the
bridges the node may route it through, as the "Shared site subnets" section of
plexsphere's agent contract (`docs/reference/api/plexd-agent-contract.md` in
plexsphere/plexsphere) describes it. The control plane sorts the entries by
address and then by prefix length, and lists the subnet in the
`routed_subnets` of the carrier's peer entry as well. plexd takes the subnet
from this block and not from `routed_subnets`. The differ compares the entries
in order and each entry's `Bridges` in order, because the order is the failover
order; a `nil` and an empty list compare equal. The WireGuard reconcile handler
hands the entries to the manager, which skips an entry with a Warn when its
subnet fails a rule of the routed subnets (`invalid`, `overlaps_mesh`,
`inside_local_network`, `duplicate`) or when no bridge names a peer of the pull
(`no_bridge`). See
[Shared subnets](../networking/wireguard.md#shared-subnets).

| Field     | Type       | JSON Tag    | Description                                         |
|-----------|------------|-------------|-----------------------------------------------------|
| `Subnet`  | `string`   | `"subnet"`  | The subnet in CIDR notation. plexd accepts an IPv4 prefix without host bits alone, and skips any other as `invalid` |
| `Bridges` | `[]string` | `"bridges"` | At most `MaxSharedSubnetBridges` node IDs, each the `node_id` of a peer of the same pull: the carrier first, then the standbys in the order the node fails over through. plexd drops a node ID that names no peer of the pull or repeats an earlier one, and keeps the first 8 of the rest. It starts on the first and moves to the next live one once the path to its bridge has been dead for the failure-detection time |

| Constant                 | Value | Description                                          |
|--------------------------|-------|------------------------------------------------------|
| `MaxSharedSubnetBridges` | `8`   | The contract's ceiling on the bridges of one entry: a carrier and up to seven standbys |

**NodeStateArea**

The `area` block of the state pull, as the "Areas" section of plexsphere's
agent contract (`docs/reference/api/plexd-agent-contract.md` in
plexsphere/plexsphere) describes it: the node's Area and its routes to the
other Areas. A nil block means the Areas do not shape the node. The differ
compares it by presence, `ID`, `Border` and the routes in order, each route's
`Prefixes` and `Via` with `slices.Equal`, so a nil and an empty list compare
equal, and the reconciler's stored snapshot copies the routes and both lists
of each. The WireGuard reconcile handler programs the routes, and the Area
forwarding reconcile handler makes a Linux border Node forward. See
[Area routes](../networking/wireguard.md#area-routes).

| Field    | Type                   | JSON Tag   | Description                                         |
|----------|------------------------|------------|-----------------------------------------------------|
| `ID`     | `string`               | `"id"`     | The node's Area |
| `Border` | `bool`                 | `"border"` | Whether the node is an active border Node: a marked node whose agent declared both `FeatureAreaRoutes` and `FeatureAreaForwarding`. A Linux node that did not declare `area_forwarding` forwards nothing for `true` and logs a Warn |
| `Routes` | `[]NodeStateAreaRoute` | `"routes"` | One entry per other Area that has an active border Node. `[]` decodes to an empty, non-nil list, and a nil and an empty list both mean no route |

**NodeStateAreaRoute**

One entry of `NodeStateArea.Routes`. The WireGuard manager skips a route whose
`AreaID` an earlier route carries (`duplicate`), whose `Via` names no peer of
the pull (`no_via`), or none of whose prefixes it accepts (`no_prefix`), each
with a Warn.

| Field      | Type       | JSON Tag     | Description                                         |
|------------|------------|--------------|-----------------------------------------------------|
| `AreaID`   | `string`   | `"area_id"`  | The Area the route reaches |
| `Prefixes` | `[]string` | `"prefixes"` | CIDRs: the Area's address range, or one host prefix per node of that Area that is no peer, and the site subnets the node reaches through that Area. plexd accepts an IPv4 prefix without host bits that is not wider than the mesh prefix, not inside a local network, no peer's host prefix and no repeat of a shared subnet, a routed subnet or an earlier prefix |
| `Via`      | `[]string` | `"via"`      | The border Nodes to send the prefixes through, each the `node_id` of a peer of the same pull, in the order the node walks. plexd drops an entry that names no peer or repeats an earlier one, keeps the first `MaxAreaRouteVia` of the rest, and moves the route along them by [the walk over via](../networking/wireguard.md#the-walk-over-via) |

| Constant          | Value | Description                                          |
|-------------------|-------|------------------------------------------------------|
| `MaxAreaRouteVia` | `8`   | The most via entries of one route a node keeps, counted after the drops |

**NodeStateUplink**

The `uplink` block of the state pull, as the "Uplink Nodes" section of
plexsphere's agent contract (`docs/reference/api/plexd-agent-contract.md` in
plexsphere/plexsphere) describes it. A nil block keeps the role the node holds.
The differ does not compare it. The [stored state](reconciliation.md#stored-state)
keeps its `uplinks` list and not `serve`: a restarted node serves nothing until
its first pull. See [Uplink Node](../networking/uplink-node.md).

| Field     | Type                     | JSON Tag    | Description                                         |
|-----------|--------------------------|-------------|-----------------------------------------------------|
| `Serve`   | `*NodeStateUplinkServe`  | `"serve"`   | The uplink role the node is assigned. `nil`, the wire's `null`, means none: plexd stops its listener and reports `stopped` |
| `Uplinks` | `[]NodeStateUplinkEntry` | `"uplinks"` | The serving uplink Nodes of the node's Area, which plexd ranks after its direct connection or proxy and reaches the control plane through. `nil`, an absent or `null` list, keeps the list plexd holds. plexd stores the list with its keys' envelopes; see [Uplink Paths](#uplink-paths) |

**NodeStateUplinkServe**

The uplink role a node serves. `uplink.ValidateServe` checks the bounds below
before the role is applied; a block it refuses keeps the role the node holds
and is logged at Warn.

| Field            | Type                   | JSON Tag            | Description                                         |
|------------------|------------------------|---------------------|-----------------------------------------------------|
| `ListenPort`     | `int`                  | `"listen_port"`     | The listener's TCP port, 1 to 65535 |
| `AllowedSources` | `[]string`             | `"allowed_sources"` | 1 to 32 prefixes without host bits that may connect. plexd intersects them with `uplink.allowed_sources` |
| `AccessKeys`     | `[]UplinkAccessKeyRef` | `"access_keys"`     | At most 8 keys a client may present. An empty list, with no local key either, admits a client without credentials |
| `Destinations`   | `[]UplinkDestination`  | `"destinations"`    | Destinations the listener connects to beside the host and port of the node's own `api.base_url` |

**UplinkAccessKeyRef**

| Field  | Type     | JSON Tag | Description                                         |
|--------|----------|----------|-----------------------------------------------------|
| `ID`   | `string` | `"id"`   | The key's lowercase UUID, which the node fetches the secret by with `FetchUplinkAccessKey` |
| `Name` | `string` | `"name"` | The user-id a client sends with the secret in `Proxy-Authorization: Basic`; not empty and without a `:` |

**UplinkDestination**

| Field  | Type     | JSON Tag | Description                                         |
|--------|----------|----------|-----------------------------------------------------|
| `Host` | `string` | `"host"` | A DNS host name or an IP literal, compared without case |
| `Port` | `int`    | `"port"` | A TCP port, 1 to 65535 |

**NodeStateUplinkEntry**

One serving uplink Node of the node's Area, which the node may reach the
control plane through. `uplink.ValidateUplinks` checks the list: at most 16
entries, each `node_id` a lowercase UUID used once, 1 to 8 addresses, a port of
1 to 65535, a priority of 0 to 65535, a fingerprint of 44 characters, and an
`access_key` that is `nil` or names a lowercase UUID and a name without a `:`.
A list it refuses changes nothing and is logged at Warn.

| Field         | Type                  | JSON Tag        | Description                                         |
|---------------|-----------------------|-----------------|-----------------------------------------------------|
| `NodeID`      | `string`              | `"node_id"`     | The uplink Node's id |
| `Addresses`   | `[]string`            | `"addresses"`   | The addresses to dial, in order |
| `Port`        | `int`                 | `"port"`        | The listener's TCP port |
| `Priority`    | `int`                 | `"priority"`    | 0 to 65535, lower first; at an equal priority before a local entry |
| `Fingerprint` | `string`              | `"fingerprint"` | The SHA-256 of the listener key's public key, padded standard base64 |
| `AccessKey`   | `*UplinkAccessKeyRef` | `"access_key"`  | The key to present, `nil` when the role holds none. Its secret is fetched with `FetchUplinkAccessKey` under the entry's `NodeID`, and the entry is used once the key is held |

### Supporting types

These types are part of the API but are not members of the state snapshot.
`SigningKeyRotation` is the payload of the `signing_key_rotated` SSE event.
`SigningKeyChangePayload` is the payload of a key change statement in
`NodeStateSigningKey.KeyChanges`. `NodeStatePullPayload` is the payload of the
state pull's signature envelope, the `Plexsphere-Pull-Signature` header.
`SessionRevocation` is the payload of the `session_revoked` SSE event.
`SessionConnectRequest` is the payload of the `session_connect` SSE event.
`SecretRef` is the entry of the local node API's secret index, fed from the
pull's `NodeStateSecret` entries (the name becomes `key`). `DataEntry` is the
shape the local node API serves for cached data entries.

**SigningKeyRotation**

| Field               | Type        | JSON Tag                | Description                                       |
|---------------------|-------------|-------------------------|--------------------------------------------------|
| `KeyID`             | `string`    | `"key_id"`              | Key id of the new current signing key            |
| `PublicKey`         | `string`    | `"public_key"`          | Base64 Ed25519 public key of the new current key |
| `PreviousKeyID`     | `string`    | `"previous_key_id"`     | Prior key id kept valid during the grace window  |
| `TransitionExpires` | `time.Time` | `"transition_expires"`  | When the previous key id stops being accepted    |

**SigningKeyChangePayload**

The incoming key a key change statement names. The statement is signed by the
outgoing key, whose id is the envelope's `key_id`. plexd refuses a statement
whose payload has an empty `key_id` or a `public_key` that does not decode to
32 bytes.

| Field       | Type     | JSON Tag       | Description                                         |
|-------------|----------|----------------|-----------------------------------------------------|
| `KeyID`     | `string` | `"key_id"`     | Id of the incoming key                              |
| `PublicKey` | `string` | `"public_key"` | The incoming 32-byte Ed25519 public key in standard base64 |

**NodeStatePullPayload**

The payload of a state pull's signature envelope. plexd decodes it after the
signature verified, and refuses the pull when a member does not match (see
[Signed Pull](control-plane-client.md#signed-pull)).

| Field        | Type     | JSON Tag            | Description                                         |
|--------------|----------|---------------------|-----------------------------------------------------|
| `NodeID`     | `string` | `"node_id"`         | The node the pull is for; plexd compares it with its own ID without regard to case |
| `Nonce`      | `string` | `"nonce,omitempty"` | The nonce the request carried in `Plexsphere-Pull-Nonce`; absent when it carried none |
| `BodySHA256` | `string` | `"body_sha256"`     | The standard base64 of the SHA-256 of the body bytes, any `Content-Encoding` undone |

**Signed pull constants**

| Constant | Value | Description |
|---|---|---|
| `PullNonceHeader` | `"Plexsphere-Pull-Nonce"` | The request header that carries a state pull's nonce |
| `PullSignatureHeader` | `"Plexsphere-Pull-Signature"` | The response header that carries a state pull's signature envelope, as the standard base64 of its compact JSON |
| `EventTypeNodeState` | `"node_state"` | The `type` of a state pull's signature envelope |
| `EventTypeSigningKeyChange` | `"signing_key_change"` | The `type` of a key change statement |

**SessionRevocation**

| Field          | Type        | JSON Tag          | Description                                        |
|----------------|-------------|-------------------|----------------------------------------------------|
| `SessionID`    | `string`    | `"session_id"`    | Id of the session the control plane revoked        |
| `JTI`          | `string`    | `"jti"`           | The revoked session token's jti, equal to `session_id`; plexd closes nothing when the two differ or `session_id` is empty |
| `RevokedAt`    | `time.Time` | `"revoked_at"`    | When the control plane revoked the session         |
| `RevokeReason` | `string`    | `"revoke_reason"` | One of the `RevokeReason*` values                  |

**RevokeReason constants**

Carried on `SessionRevocation.RevokeReason`. The first four are operator-driven,
supplied on the explicit revoke call; the last two are set by the control
plane's sweeper. The description names the `terminated_by` plexd reports on the
`session_ended` row of the session the event closes. An empty or unrecognised
value is reported as `operator_revoke` too, with a Warn.

| Constant                             | Value                     | Description                                      |
|--------------------------------------|---------------------------|--------------------------------------------------|
| `RevokeReasonOperatorRequest`        | `operator_request`        | Operator-driven; reported as `operator_revoke`   |
| `RevokeReasonPolicyViolation`        | `policy_violation`        | Operator-driven; reported as `operator_revoke`   |
| `RevokeReasonIdentityCompromise`     | `identity_compromise`     | Operator-driven; reported as `operator_revoke`   |
| `RevokeReasonResourceDecommissioned` | `resource_decommissioned` | Operator-driven; reported as `operator_revoke`   |
| `RevokeReasonTTLExpired`             | `ttl_expired`             | Sweeper, at the session's hard expiry; reported as `ttl_expired` |
| `RevokeReasonIdleTimeout`            | `idle_timeout`            | Sweeper, at the session's idle timeout; reported as `idle_timeout` |

**SessionConnectRequest**

Its shape is the control plane's `access.SessionConnectRequested` event. The
payload also carries that event's `event_id` and `occurred_at` header members,
which plexd does not read.

| Field          | Type        | JSON Tag          | Description                                        |
|----------------|-------------|-------------------|----------------------------------------------------|
| `SessionID`    | `string`    | `"session_id"`    | Id of the ssh or desktop session a client attached to |
| `ConnectionID` | `string`    | `"connection_id"` | One-time id of the connection the node is asked to open; the last segment of [`GET /v1/nodes/{node_id}/sessions/{session_id}/connections/{connection_id}`](api-endpoints.md#get-v1-nodes-node-id-sessions-session-id-connections-connection-id). plexd opens nothing when it or `session_id` is empty |
| `ExpiresAt`    | `time.Time` | `"expires_at"`    | When the control plane stops accepting the connection. plexd does not judge it against its own clock; the control plane refuses a late connection with `404 session_connection_not_found` |

**DataEntry**

| Field        | Type              | JSON Tag       | Description              |
|--------------|-------------------|----------------|--------------------------|
| `Key`        | `string`          | `"key"`        | Entry key                |
| `ContentType`| `string`          | `"content_type"`| MIME content type       |
| `Payload`    | `json.RawMessage` | `"payload"`    | Arbitrary JSON payload   |
| `Version`    | `int`             | `"version"`    | Entry version            |
| `UpdatedAt`  | `time.Time`       | `"updated_at"` | Last update timestamp    |

**SecretRef**

| Field    | Type   | JSON Tag    | Description      |
|----------|--------|-------------|------------------|
| `Key`    | `string`| `"key"`    | The Secret's name, from `NodeStateSecret.Name` |
| `Version`| `int`  | `"version"` | Secret version   |

## Secrets

### `GET /v1/nodes/{node_id}/secrets/{key}`

**SecretEnvelope**

The raw AES-256-GCM envelope served by the endpoint. Unlike every other type on
this page it carries **no JSON tags**: `Data` is read from the octet-stream body,
`Version` and `KID` from response headers — the type is never JSON-marshaled or
unmarshaled.

| Field     | Type     | Source                                      | Description                                          |
|-----------|----------|---------------------------------------------|------------------------------------------------------|
| `Data`    | `[]byte` | Response body (`application/octet-stream`)  | `<12-byte nonce> \|\| <ciphertext + 16-byte GCM tag>` |
| `Version` | `int`    | `X-Plexsphere-Secret-Version` header        | Version of the returned secret                       |
| `KID`     | `string` | `X-Plexsphere-Secret-KID` header            | Key id of the NSK the envelope was sealed under      |

## Edge PSK

### `GET /v1/nodes/{node_id}/peers/{peer_node_id}/psk`

**EdgePSKEnvelope**

The pairwise WireGuard PSK for one edge, sealed under the calling node's NSK with
AES-256-GCM. Like `SecretEnvelope` it carries **no JSON tags**: `Data` is read
from the octet-stream body, `KID` and `Epoch` from response headers, and the type
is never JSON-marshaled or unmarshaled. `FetchEdgePSK` refuses a body of any other
length than `EdgePSKEnvelopeSize` and a response that lacks either header. `Data`
is key material and is never logged.

| Field   | Type     | Source                                      | Description                                          |
|---------|----------|---------------------------------------------|------------------------------------------------------|
| `Data`  | `[]byte` | Response body (`application/octet-stream`)  | `<12-byte nonce> \|\| <32-byte PSK + 16-byte GCM tag>`, exactly `EdgePSKEnvelopeSize` bytes |
| `KID`   | `string` | `X-Plexsphere-PSK-KID` header               | Key id of the NSK the envelope was sealed under; required, but plexd holds one NSK and selects nothing by it |
| `Epoch` | `string` | `X-Plexsphere-PSK-Epoch` header             | PSK epoch; required, part of the additional authenticated data and used verbatim |

The wireguard package opens `Data` under the 32-byte NSK with the additional
authenticated data `plexsphere/mesh/edge-psk/v1|<self node id>|<peer node id>|<epoch>`,
both node IDs trimmed and lowercased. It refuses an envelope whose epoch sorts
below the highest epoch it already accepted for the edge. That floor survives a
change of the peer's public key and lives in memory. The state store keeps each
envelope with its epoch, sealed as served, and a restart that restores them
raises the floor to the stored epochs again. See
[Edge PSKs](../networking/wireguard.md#edge-psks) for the fetch rule and how plexd
handles each answer.

**Constants**

| Constant              | Value | Description                                                       |
|-----------------------|-------|-------------------------------------------------------------------|
| `EdgePSKEnvelopeSize` | `60`  | Exact envelope length: 12-byte nonce, 32-byte PSK, 16-byte GCM tag |

## Published Hooks

### `GET /v1/nodes/{node_id}/hooks/{name}/versions/{version}`

**NodeHookVersion**

The `200` body of the hook version fetch: the signed envelope that describes one
published hook version, and the script. The script sits outside the envelope, so
the signature covers its checksum in the payload rather than its bytes.
`FetchHookVersion` decodes the body and verifies nothing; the rollout installer
checks the envelope type, the payload, the signature and the script's digest
before it writes anything (see
[Verification](../actions/remote-actions-hooks.md#verification)).

| Field          | Type       | JSON Tag          | Description                                         |
|----------------|------------|-------------------|-----------------------------------------------------|
| `Envelope`     | `Envelope` | `"envelope"`      | The signed envelope: the members of an [event envelope](event-verification.md#envelope), with `type` `hook_version`, `id` the version id, `scope` the Domain of the hook's Project, and `issued_at` the instant the version was signed. Its payload is a `HookVersionPayload` |
| `ScriptBase64` | `string`   | `"script_base64"` | The script, standard base64                         |

**HookVersionPayload**

The payload of a `hook_version` envelope. `Name` and `Version` repeat the pair
the node fetched. The last four fields are the hook's sidecar fields, signed
together with its checksum; the installer writes them into the sidecar of the
installed script.

| Field            | Type            | JSON Tag                      | Description                                        |
|------------------|-----------------|-------------------------------|----------------------------------------------------|
| `ProjectID`      | `string`        | `"project_id"`                | The Project that published the hook; plexd does not check it |
| `Name`           | `string`        | `"name"`                      | The hook's name                                    |
| `Version`        | `int`           | `"version"`                   | The published version                              |
| `Checksum`       | `string`        | `"checksum"`                  | SHA-256 of the script, in the encoding of `NodeStateHook.Checksum` |
| `Description`    | `string`        | `"description,omitempty"`     | What the hook does; sent only when the version declares it |
| `Parameters`     | `[]ActionParam` | `"parameters,omitempty"`      | What the hook expects; sent only when the version declares them |
| `TimeoutSeconds` | `int64`         | `"timeout_seconds,omitempty"` | The hook's timeout in seconds; sent only when the version declares one. plexd installs a value from 0 to 86400 |
| `SandboxLevel`   | `string`        | `"sandbox_level"`             | Always sent. plexd installs `none` or an empty value only |

**Constants**

| Constant                  | Value         | Description                                          |
|---------------------------|---------------|------------------------------------------------------|
| `HookVersionEnvelopeType` | `hook_version` | The `type` of the envelope a published hook version is signed in. The envelope never rides the event stream |

## Reports

### `PUT` / `DELETE /v1/nodes/{node_id}/state/reports/{key}`

Per-key node state reports. `PUT` upserts the report at `{key}`; `DELETE` removes
it. `{key}` follows the report key grammar `^[a-z][a-z0-9._-]{0,127}$`, and
`Value` is capped at 4096 bytes. See
[Control Plane API Endpoints](api-endpoints.md#reports) for the wire examples and
error taxonomy.

**NodeStateReportRequest** (`PUT` body)

| Field         | Type     | JSON Tag                    | Description                                |
|---------------|----------|-----------------------------|--------------------------------------------|
| `Value`       | `string` | `"value"`                   | Opaque report payload (at most 4096 bytes) |
| `WorkloadTag` | `string` | `"workload_tag,omitempty"`  | Owning workload; absent when unattributed  |

**NodeStateReportResponse** (`200 OK` on `PUT`)

`DELETE` returns `204 No Content` with no body (or `404` `report_not_found` when
the key has no report).

| Field        | Type        | JSON Tag        | Description                     |
|--------------|-------------|-----------------|---------------------------------|
| `AcceptedAt` | `time.Time` | `"accepted_at"` | Server receive time             |
| `Key`        | `string`    | `"key"`         | Echoes the addressed report key |

## Executions

The `executions` block of the state snapshot and the single execution callback the
node posts back to `POST /v1/nodes/{node_id}/executions/{execution_id}`.

### `executions` block of `GET /v1/nodes/{node_id}/state`

**NodeStateExecution**

One pending action dispatch. The block is the delivery channel for action
dispatches: it is always present (`[]` when empty, never `null`) and ordered by
`RequestedAt`, then `ExecutionID`. An entry keeps reappearing on every pull until
its execution reaches a terminal status through the execution callback, so a
consumer must tolerate re-observing the same `ExecutionID`. The entry carries **no**
callback URL and **no** hook checksum.

| Field         | Type             | JSON Tag         | Description                                            |
|---------------|------------------|------------------|--------------------------------------------------------|
| `ExecutionID` | `string`         | `"execution_id"` | Execution identifier                                   |
| `Action`      | `string`         | `"action"`       | Action name: a builtin, a hook, or a PlexdHook's `metadata.name` |
| `Type`        | `string`         | `"type"`         | One of the `ActionKind*` values                        |
| `Parameters`  | `map[string]json.RawMessage` | `"parameters"` | Action parameters, each held as raw JSON so a large integer keeps every digit; nullable, a JSON `null` decodes to a nil map |
| `Status`      | `string`         | `"status"`       | `pending`, `ack`, or `started`                         |
| `RequestedAt` | `time.Time`      | `"requested_at"` | When the control plane dispatched the execution        |
| `ExpiresAt`   | `time.Time`      | `"expires_at"`   | Absolute UTC deadline, **not** a relative timeout      |
| `CancelRequestedAt` | `*time.Time` | `"cancel_requested_at,omitempty"` | Present only on a `started` entry, once an operator cancelled the Execution; its presence is the signal to stop the run, and plexd never compares its value with its own clock. A JSON `null` and an absent key both decode to nil, and a value that is not an RFC 3339 string fails the decode of the whole state response (see [Cancel](../actions/remote-actions-hooks.md#cancel)) |

**ActionKind constants**

| Constant            | Value     | Description                            |
|---------------------|-----------|----------------------------------------|
| `ActionKindBuiltin` | `builtin` | Dispatches an action built into plexd  |
| `ActionKindHook`    | `hook`    | Dispatches a hook registered by the node |
| `ActionKindPlexdHook` | `plexd_hook` | Dispatches a PlexdHook resource of the node's cluster, run as a Kubernetes Job (see [Kubernetes CRD Hooks](../actions/remote-actions-hooks.md#kubernetes-crd-hooks)) |

**Pull-only execution status**

| Constant                 | Value     | Description                                                        |
|--------------------------|-----------|--------------------------------------------------------------------|
| `ExecutionStatusPending` | `pending` | Dispatched and not yet acknowledged; observed only on the pull block and **never** reported by a node on the callback |

The other two statuses an entry can carry, `ack` and `started`, are the
node-reportable constants listed below.

### `POST /v1/nodes/{node_id}/executions/{execution_id}`

A single callback advances an execution through its lifecycle, posted once per
transition: `ack` → `started` → `succeeded` | `failed` | `cancelled`.

**ExecutionCallbackRequest**

| Field                | Type              | JSON Tag                          | Description                                             |
|----------------------|-------------------|-----------------------------------|---------------------------------------------------------|
| `Status`             | `string`          | `"status"`                        | One of the `ExecutionStatus*` values                    |
| `ExitCode`           | `*int`            | `"exit_code,omitempty"`           | Process exit code on a terminal callback (explicit zero)|
| `Error`              | `string`          | `"error,omitempty"`               | Failure reason on a `failed` terminal                   |
| `DeclaredOutputBytes`| `int64`           | `"declared_output_bytes,omitempty"`| Captured output length; over 16 KiB drives the presign  |
| `Output`             | `*ExecutionOutput`| `"output,omitempty"`              | Captured output on a terminal callback                  |

**ExecutionOutput**

| Field       | Type   | JSON Tag               | Description                                          |
|-------------|--------|------------------------|------------------------------------------------------|
| `Inline`    | `string`| `"inline,omitempty"`  | Base64 output body, used only when at most 16 KiB    |
| `ObjectKey` | `string`| `"object_key,omitempty"`| Object-store key of an uploaded over-ceiling output|
| `SHA256`    | `string`| `"sha256,omitempty"`  | Lowercase-hex SHA-256 of the uploaded bytes          |

**ExecutionCallbackResponse**

| Field            | Type   | JSON Tag                       | Description                                              |
|------------------|--------|--------------------------------|----------------------------------------------------------|
| `Status`         | `string`| `"status"`                    | The new invocation status                                |
| `OutputUploadURL`| `string`| `"output_upload_url,omitempty"`| Presigned PUT URL, set only on the declaring callback    |

**ExecutionStatus constants**

| Constant                  | Value        | Description                                    |
|---------------------------|--------------|------------------------------------------------|
| `ExecutionStatusAck`      | `ack`        | Acknowledges receipt of the action request     |
| `ExecutionStatusStarted`  | `started`    | Reports that the action has begun running       |
| `ExecutionStatusSucceeded`| `succeeded`  | Terminal callback for a successful run          |
| `ExecutionStatusFailed`   | `failed`     | Terminal callback for a failed run              |
| `ExecutionStatusCancelled`| `cancelled`  | Terminal callback for a cancelled run           |

## Observability

The control-plane leg of the three ingest endpoints sends the flattened wire
types below and receives an `IngestReceipt` on `202 Accepted`. The internal
pipeline and the optional local endpoint keep the richer `MetricPoint` /
`LogEntry` / `AuditEntry` shapes; see
[Metrics Collection](../observability/metrics-collection.md),
[Log Forwarding](../observability/log-forwarding.md), and
[Audit Forwarding](../observability/audit-forwarding.md).

### `POST /v1/nodes/{node_id}/metrics`

Body is a JSON array of `MetricSample`.

**MetricSample**

| Field       | Type                | JSON Tag             | Description                                                    |
|-------------|---------------------|----------------------|----------------------------------------------------------------|
| `Group`     | `string`            | `"group"`            | Wire group: `node_resources`, `tunnel_health`, `peer_latency`, or `agent_stats` |
| `Name`      | `string`            | `"name"`             | Sample name                                                    |
| `Value`     | `float64`           | `"value"`            | Sample value                                                   |
| `Labels`    | `map[string]string` | `"labels,omitempty"` | Dimensions (e.g. `peer_id`); absent when the sample has none   |
| `Timestamp` | `time.Time`         | `"timestamp"`        | Sample time                                                    |

**MetricPoint** — internal pipeline and local-endpoint format; `MetricBatch` is a
type alias for `[]MetricPoint`

| Field      | Type              | JSON Tag            | Description          |
|------------|-------------------|---------------------|----------------------|
| `Timestamp`| `time.Time`       | `"timestamp"`       | Measurement time     |
| `Group`    | `string`          | `"group"`           | Metric group name    |
| `PeerID`   | `string`          | `"peer_id,omitempty"`| Optional peer ID    |
| `Data`     | `json.RawMessage` | `"data"`            | Metric data payload  |

### `POST /v1/nodes/{node_id}/logs`

Body is NDJSON: one `LogLine` per line.

**LogLine**

| Field       | Type        | JSON Tag              | Description                                                    |
|-------------|-------------|-----------------------|----------------------------------------------------------------|
| `Severity`  | `string`    | `"severity"`          | Syslog severity: `emerg`, `alert`, `crit`, `err`, `warning`, `notice`, `info`, `debug` |
| `Unit`      | `string`    | `"unit,omitempty"`    | Systemd unit; absent when unknown                              |
| `Hostname`  | `string`    | `"hostname,omitempty"`| Origin hostname; absent when unknown                           |
| `Message`   | `string`    | `"message"`           | Log message (non-empty)                                        |
| `Timestamp` | `time.Time` | `"timestamp"`         | Log time                                                       |

**LogEntry** — internal pipeline and local-endpoint format; `LogBatch` is a type
alias for `[]LogEntry`

| Field      | Type        | JSON Tag      | Description        |
|------------|-------------|---------------|--------------------|
| `Timestamp`| `time.Time` | `"timestamp"` | Log timestamp      |
| `Source`   | `string`    | `"source"`    | Log source         |
| `Unit`     | `string`    | `"unit"`      | Systemd unit       |
| `Message`  | `string`    | `"message"`   | Log message        |
| `Severity` | `string`    | `"severity"`  | Log level          |
| `Hostname` | `string`    | `"hostname"`  | Origin hostname    |

### `POST /v1/nodes/{node_id}/audit`

Body is NDJSON: one `AuditEvent` per line.

**AuditEvent**

| Field       | Type        | JSON Tag      | Description                     |
|-------------|-------------|---------------|---------------------------------|
| `Source`    | `string`    | `"source"`    | Wire source: `auditd`, `k8s`, or `plexd`  |
| `Action`    | `string`    | `"action"`    | Action performed (non-empty)    |
| `Outcome`   | `string`    | `"outcome"`   | Outcome (non-empty)             |
| `Timestamp` | `time.Time` | `"timestamp"` | Event time                      |

**AuditEntry** — internal pipeline and local-endpoint format; `AuditBatch` is a
type alias for `[]AuditEntry`

| Field      | Type              | JSON Tag       | Description         |
|------------|-------------------|----------------|---------------------|
| `Timestamp`| `time.Time`       | `"timestamp"`  | Event timestamp     |
| `Source`   | `string`          | `"source"`     | Audit source        |
| `EventType`| `string`          | `"event_type"` | Audit event type    |
| `Subject`  | `json.RawMessage` | `"subject"`    | Who performed it    |
| `Object`   | `json.RawMessage` | `"object"`     | What was affected   |
| `Action`   | `string`          | `"action"`     | Action performed    |
| `Result`   | `string`          | `"result"`     | Action result       |
| `Hostname` | `string`          | `"hostname"`   | Origin hostname     |
| `Raw`      | `string`          | `"raw"`        | Raw audit record    |

### Ingest receipt

**IngestReceipt** (`202 Accepted` for all three ingest endpoints)

| Field        | Type        | JSON Tag        | Description                                |
|--------------|-------------|-----------------|--------------------------------------------|
| `AcceptedAt` | `time.Time` | `"accepted_at"` | When the control plane accepted the batch  |
| `Records`    | `int`       | `"records"`     | Number of records accepted from the batch  |

## Capabilities

### `PUT /v1/nodes/{node_id}/capabilities`

**CapabilityManifestRequest**

| Field                   | Type                    | JSON Tag                                | Description                                             |
|-------------------------|-------------------------|-----------------------------------------|---------------------------------------------------------|
| `BinaryVersion`         | `string`                | `"binary_version"`                      | Agent version, non-empty after trimming                 |
| `BinaryChecksum`        | `string`                | `"binary_checksum"`                     | Running binary's SHA-256: 32 bytes, standard-padded base64 |
| `SSHHostKeyFingerprint` | `string`                | `"ssh_host_key_fingerprint,omitempty"`  | Optional `SHA256:<base64>` host-key fingerprint         |
| `DeclaredHooks`         | `[]DeclaredHook`        | `"declared_hooks,omitempty"`            | Optional hook declarations, at most 128, unique names   |
| `PlexdHooks`            | `[]DiscoveredPlexdHook` | `"plexd_hooks,omitempty"`               | Optional PlexdHook resources in the ServiceAccount's namespace, at most 128, unique names |
| `BuiltinActions`        | `[]ActionInfo`          | `"builtin_actions,omitempty"`           | Optional builtin action inventory sorted by name, at most 128 actions of at most 64 parameters |
| `HookRolloutErrors`     | `[]HookRolloutError`    | `"hook_rollout_errors,omitempty"`       | Optional: the published hook versions the last pull listed that the node could not install, at most 64. Omitted when nil rather than sent as `null`; the control plane stores an absent list as `[]`, so the node clears an error by leaving it out |

**DeclaredHook**

| Field            | Type            | JSON Tag                      | Description                                        |
|------------------|-----------------|-------------------------------|----------------------------------------------------|
| `Name`           | `string`        | `"name"`                      | Hook identifier, non-empty                         |
| `Checksum`       | `string`        | `"checksum"`                  | Hook payload SHA-256: 32 bytes, standard-padded base64 |
| `Description`    | `string`        | `"description,omitempty"`     | What the hook does, at most 4096 characters        |
| `Parameters`     | `[]ActionParam` | `"parameters,omitempty"`      | What the hook expects, in sidecar order, at most 64. Each `Name` is non-empty after trimming and unique within the hook, and `Name`, `Type`, `Default`, and `Description` are at most 4096 characters each |
| `TimeoutSeconds` | `int64`         | `"timeout_seconds,omitempty"` | The timeout the sidecar declares, in whole seconds from 0 to 86400. 0 means none declared |
| `SandboxLevel`   | `string`        | `"sandbox_level,omitempty"`   | The sandbox level the sidecar declares, at most 64 characters, free-form |
| `Source`         | `string`        | `"source,omitempty"`          | `rollout` for a script installed from a published version. Empty, and off the wire, for every other hook: the contract reads an absent `source` as `local`. The contract also accepts `local`, and answers any other value with `400 declared_hook_invalid` |
| `Version`        | `int`           | `"version,omitempty"`         | The published version installed, 1 to 2147483647. Required with `source` `rollout` and refused on any other entry, both with `400 declared_hook_invalid`, so it is zero, and off the wire, for every other entry |

The four fields after `Checksum` come from the hook's sidecar and describe the
hook. They gate nothing at the control plane and sit outside its digest, so a
hand-placed hook with no sidecar marshals to `name` and `checksum` alone. plexd
applies the sidecar's `timeout` and `sandbox` when it runs the hook. Characters
are Unicode code points, and a NUL in any of these strings is refused.

`Source` and `Version` mark a hook a rollout installed. The control plane then
takes the published checksum of that version as the hook's baseline instead of
the first digest the node reported, so a rolled-out hook is never trusted on
first use. A hand-placed hook is sent with neither key, so a node with no
rolled-out hook sends the manifest it sent before rollouts existed.

**HookRolloutError** — one published hook version the node could not install.
`Name` and `Version` are the pair the pull listed, so the operator's per-node
rollout status can put the error beside the rollout that caused it.

| Field     | Type     | JSON Tag             | Description                                        |
|-----------|----------|----------------------|----------------------------------------------------|
| `Name`    | `string` | `"name"`             | The hook name, as the pull listed it               |
| `Version` | `int`    | `"version"`          | The version the pull listed, 1 to 2147483647       |
| `Code`    | `string` | `"code"`             | What went wrong, matching `^[a-z0-9_]{1,64}$`: one of the `HookRolloutCode` constants below |
| `Detail`  | `string` | `"detail,omitempty"` | An explanation, at most 1024 code points with no NUL. plexd replaces a NUL with U+FFFD and cuts a longer detail |

More than 64 entries answer `400 hook_rollout_errors_too_many`, and an entry that
breaks a limit `400 hook_rollout_error_invalid`. plexd sends at most 64, sorted
by name, and keeps each entry inside the limits.

**Hook source and rollout constants**

| Constant                            | Value                 | Description |
|-------------------------------------|-----------------------|-------------|
| `HookSourceLocal`                   | `local`               | A hook placed on the node by other means than a rollout, such as a script in `hooks_dir`. `HookInfo.Source` carries it; the manifest leaves the key off |
| `HookSourceRollout`                 | `rollout`             | A script installed from a published hook version |
| `HookRolloutCodeCollision`          | `collision`           | `hooks_dir` holds a hook of the rollout's name |
| `HookRolloutCodeVerificationFailed` | `verification_failed` | The version's signature or checksum did not verify |
| `HookRolloutCodeFetchFailed`        | `fetch_failed`        | The version could not be fetched |
| `HookRolloutCodeInstallFailed`      | `install_failed`      | The version could not be installed, or will not be on this platform or under this configuration |
| `MaxHookRolloutErrors`              | `64`                  | The most `hook_rollout_errors` entries one manifest may carry |
| `MaxHookRolloutDetailChars`         | `1024`                | The longest `detail`, in Unicode code points |

The control plane accepts any code that matches the pattern and shows it as
sent, so a newer agent's code never refuses the manifest.

**DiscoveredPlexdHook** — one `PlexdHook` resource as the manifest reports it
(the contract's `PlexdHook` schema).

| Field            | Type                | JSON Tag                      | Description                                        |
|------------------|---------------------|-------------------------------|----------------------------------------------------|
| `Name`           | `string`            | `"name"`                      | Resource name, unique within its namespace         |
| `ImageDigest`    | `string`            | `"image_digest"`              | Hook image digest, canonical `sha256:<64 lowercase hex>` |
| `Parameters`     | `map[string]string` | `"parameters,omitempty"`      | The spec's name/value list folded into a map       |
| `TimeoutSeconds` | `int64`             | `"timeout_seconds,omitempty"` | Execution timeout; never set, because the CRD has no timeout field |
| `Sandbox`        | `bool`              | `"sandbox,omitempty"`         | `true` unless the hook is privileged               |

The handler decodes this body with `DisallowUnknownFields`, so the manifest
carries these fields and nothing else. Three consequences are worth stating
outright:

- **The digest is base64, never hex.** Both checksum fields are declared
  `format: byte`, so a hex digest decodes to 48 bytes and is refused with
  `binary_checksum_invalid`. `integrity.WireChecksum` converts the hex form the
  integrity package works in into the wire form.
- **One refused entry costs the whole manifest.** An inventory entry that breaks
  an invariant is answered `422`, and the binary version and checksum are lost
  with it. plexd therefore sends only entries it knows are valid: at most 128 per
  inventory, at most 64 parameters per action, unique names, and a canonical
  image digest on every PlexdHook. A declared hook's metadata that breaks a limit
  is answered `400`, not `422`: `declared_hooks_too_many` past 64 parameters and
  `declared_hook_invalid` otherwise. plexd leaves such a field off with a warning,
  and a manifest refused anyway for its metadata goes out again in the short
  `name` and `checksum` form.
- **Empty inventories are omitted.** Both inventory fields,
  `ActionInfo.Parameters`, and `DeclaredHook.Parameters` are `omitempty`, so an
  empty list leaves its key off instead of sending `null` where the contract
  expects an array.

A missing key means none, because the control plane replaces its stored row on
every PUT. A manifest that leaves `declared_hooks` or `plexd_hooks` off clears
that list; it does not keep what the last manifest reported.

**BinaryInfo** — the node API's local view of the running binary. The control
plane receives the same two values as the manifest's flat fields.

| Field    | Type   | JSON Tag    | Description        |
|----------|--------|-------------|--------------------|
| `Version`| `string`| `"version"`| Binary version     |
| `Checksum`| `string`| `"checksum"`| Binary checksum  |

**ActionInfo**

| Field        | Type            | JSON Tag        | Description            |
|--------------|-----------------|-----------------|------------------------|
| `Name`       | `string`        | `"name"`        | Action name            |
| `Description`| `string`        | `"description"` | Action description     |
| `Parameters` | `[]ActionParam` | `"parameters"`  | Action parameters      |

**ActionParam**

| Field        | Type   | JSON Tag        | Description              |
|--------------|--------|-----------------|--------------------------|
| `Name`       | `string`| `"name"`       | Parameter name           |
| `Type`       | `string`| `"type"`       | Parameter type           |
| `Required`   | `bool` | `"required"`    | Whether required         |
| `Default`    | `string`| `"default,omitempty"` | Default value for optional parameters |
| `Description`| `string`| `"description"`| Parameter description   |

**HookInfo**

| Field        | Type            | JSON Tag        | Description           |
|--------------|-----------------|-----------------|-----------------------|
| `Name`       | `string`        | `"name"`        | Hook name             |
| `Description`| `string`        | `"description"` | Hook description      |
| `Source`     | `string`        | `"source"`      | Where the hook came from: `local` for a hook in `hooks_dir`, `rollout` for one plexd installed from a published version |
| `Checksum`   | `string`        | `"checksum"`    | Source checksum       |
| `Parameters` | `[]ActionParam` | `"parameters"`  | Hook parameters       |
| `Timeout`    | `string`        | `"timeout"`     | Execution timeout     |
| `Sandbox`    | `string`        | `"sandbox"`     | Sandbox type          |
| `Version`    | `int`           | `"version,omitempty"` | The published version a rolled-out hook was installed from; zero, and omitted, for a `local` hook |

## NAT Endpoint

### `PUT /v1/nodes/{node_id}/endpoint`

**EndpointRequest**

| Field        | Type        | JSON Tag        | Description                            |
|--------------|-------------|-----------------|----------------------------------------|
| `Endpoint`   | `string`    | `"endpoint"`    | Discovered public endpoint (`ip:port`) |
| `NATType`    | `string`    | `"nat_type"`    | Wire NAT type (`full_cone`, `restricted`, `port_restricted`, `symmetric`, `unknown`) |
| `PortMapping` | `string`   | `"port_mapping,omitempty"` | Whether the NAT kept the STUN probe's source port: `preserved` or `translated`; omitted when empty |
| `ReportedAt` | `time.Time` | `"reported_at"` | RFC 3339 UTC, stamped fresh per attempt |

**EndpointResponse**

| Field        | Type        | JSON Tag        | Description                            |
|--------------|-------------|-----------------|----------------------------------------|
| `AcceptedAt` | `time.Time` | `"accepted_at"` | Server receive time                    |
| `StaleAfter` | `time.Time` | `"stale_after"` | Deadline after which the endpoint is stale; drives the re-report cadence |

The response does not carry peer endpoints. Each peer's direct endpoint rides the
state pull as `SnapshotPeer.Endpoint` (see [State](#state)). A
`peer_endpoint_changed` SSE event only triggers a reconcile, and plexd never
decodes its payload.

## Endpoint Candidates

### `PUT /v1/nodes/{node_id}/endpoint-candidates`

The node's local interface addresses, each joined with its WireGuard listen
port. Each report replaces the previous set. Peers receive the set as
`SnapshotPeer.EndpointCandidates` (see [State](#state)). See
[Control Plane API Endpoints](api-endpoints.md#put-v1-nodes-node-id-endpoint-candidates)
for the field rules and error taxonomy.

**EndpointCandidatesRequest**

| Field        | Type        | JSON Tag        | Description                                    |
|--------------|-------------|-----------------|------------------------------------------------|
| `Candidates` | `[]string`  | `"candidates"`  | 0 to `MaxEndpointCandidates` (8) distinct `host:port` strings, an IPv6 host in brackets and without a zone; `[]` when empty, never `null`. An empty array withdraws every earlier candidate |
| `ReportedAt` | `time.Time` | `"reported_at"` | RFC 3339 UTC; the server refuses a value more than 60s from its own time with `400 endpoint_clock_skew` |

`ReportEndpointCandidates` sends a nil `Candidates` as an empty array, on a
copy, so the caller's request is left as passed: the control plane answers
`null` with `400 malformed_endpoint_candidates`. More than
`MaxEndpointCandidates` entries return an error matching
`ErrEndpointCandidatesTooMany` without sending a request.

**EndpointCandidatesResponse** (`200 OK`)

| Field        | Type        | JSON Tag        | Description                                    |
|--------------|-------------|-----------------|------------------------------------------------|
| `AcceptedAt` | `time.Time` | `"accepted_at"` | Server receive time                            |
| `StaleAfter` | `time.Time` | `"stale_after"` | Deadline after which the control plane drops the set; drives the next report |

**Constants**

| Constant                | Value | Description                                          |
|-------------------------|-------|------------------------------------------------------|
| `MaxEndpointCandidates` | `8`   | Most candidates one report may carry                 |

## Handshakes

### `POST /v1/nodes/{node_id}/handshakes`

The per-peer WireGuard handshake report the control plane derives mesh edge
health from. The handler decodes with unknown fields refused, and every `400`
refuses the whole report. See
[Control Plane API Endpoints](api-endpoints.md#mesh-edge-health) for the wire
examples and error taxonomy.

**HandshakeReportRequest**

| Field        | Type                    | JSON Tag        | Description                                    |
|--------------|-------------------------|-----------------|------------------------------------------------|
| `ObservedAt` | `time.Time`             | `"observed_at"` | Node wall clock when the report was assembled; the server refuses a skew above 60s |
| `Peers`      | `[]HandshakeReportPeer` | `"peers"`       | 0 to `MaxHandshakeReportPeers` (4096) entries; `[]` when empty, never `null` |

`ReportHandshakes` replaces a nil `Peers` with an empty slice before it marshals
the body, because the control plane answers `null` with
`400 malformed_handshake_report`. More than `MaxHandshakeReportPeers` entries
return an error matching `ErrHandshakeReportTooMany` without sending a request.

**HandshakeReportPeer**

| Field                     | Type     | JSON Tag                       | Description                                    |
|---------------------------|----------|--------------------------------|------------------------------------------------|
| `PeerNodeID`              | `string` | `"peer_node_id"`               | Peer node ID, a non-zero UUID; unique within the report |
| `LastHandshakeAgeSeconds` | `int32`  | `"last_handshake_age_seconds"` | Seconds since the latest completed handshake, 0 to 2147483647 |
| `Endpoint`                | `string` | `"endpoint"`                   | Endpoint WireGuard uses for the peer, `host:port` with an IPv6 host in brackets; a non-zero port, a specified address and no zone |
| `RTTMicroseconds`         | `*int32` | `"rtt_microseconds,omitempty"` | Round-trip time to the peer through the tunnel in whole microseconds, 1 to 2147483647; nil when the node holds no measurement, which leaves the member off the wire. A control plane older than plexsphere/plexsphere#1145 refuses a report that carries it with `400 malformed_handshake_report` |
| `SharedSubnets`           | `[]string` | `"shared_subnets,omitempty"` | The subnets of the pull's `shared_subnets` the node routes through the peer when it assembles the report, as CIDRs without host bits, none repeated, at most `MaxHandshakeSharedSubnets` (256). An absent member, `null` and `[]` all mean none, and the control plane then clears what it stored for the edge. A control plane that predates the member refuses a report that carries it with `400 malformed_handshake_report`; plexd sends it only for a subnet a pull named, which such a control plane never does |

The three required fields are not `omitempty`: an age of 0, a handshake within the last second, has to reach the wire rather than be dropped as a zero value and refused as missing. `RTTMicroseconds` is a pointer with `omitempty`, so only a missing measurement leaves it off. `SharedSubnets` is `omitempty` too, so an entry of a peer that holds no shared subnet sends no member.

**HandshakeReportResponse** (`200 OK`)

| Field        | Type        | JSON Tag        | Description                                    |
|--------------|-------------|-----------------|------------------------------------------------|
| `AcceptedAt` | `time.Time` | `"accepted_at"` | Server receive time every age was anchored on  |
| `Recorded`   | `int`       | `"recorded"`    | Entries stored as the latest observation of their edge |
| `Ignored`    | `int`       | `"ignored"`     | Entries naming the node itself, an unknown node, a node of another Domain, or a deregistered peer |

**Constants**

| Constant                  | Value  | Description                                          |
|---------------------------|--------|------------------------------------------------------|
| `MaxHandshakeReportPeers` | `4096` | Most entries one report may carry (the contract's `maxItems`) |
| `MaxHandshakeSharedSubnets` | `256` | Most `shared_subnets` one entry may carry; the control plane refuses a longer list whole with `400 malformed_handshake_report` |

## Relay Status

### `PUT /v1/nodes/{node_id}/relay-status`

The state of a bridge's relay, which the control plane reads to stop assigning
a relay that does not run. The handler decodes with unknown members refused, and
`State` decides which other members a report carries. See
[Control Plane API Endpoints](api-endpoints.md#relay-status) for the wire
examples and error taxonomy, and
[NAT Relay](../bridge/nat-relay.md#relay-status-report) for how plexd derives
the state.

**RelayStatusRequest**

| Field          | Type     | JSON Tag                    | Description                                    |
|----------------|----------|-----------------------------|------------------------------------------------|
| `State`        | `string` | `"state"`                   | One of the `RelayState*` constants             |
| `ListenPort`   | `int`    | `"listen_port,omitempty"`   | The relay's UDP port, 1..65535; set for `running` and `bind_failed`, left 0 and so omitted otherwise |
| `BoundSeconds` | `*int64` | `"bound_seconds,omitempty"` | Whole seconds since the relay socket was bound, 0 to `MaxRelayStatusBoundSeconds`; set for `running`, left nil and so omitted otherwise |

`BoundSeconds` is a pointer because 0 is a valid value, for a socket bound less
than a second ago: a plain `int64` with `omitempty` would drop it, and the
control plane would refuse the `running` report with
`400 invalid_relay_status`. `ListenPort` stays a plain `int`: 0 is never a valid
port, and the two states that forbid the member leave it 0, so `omitempty` drops
it exactly where it must be absent. A member the state requires or forbids is
refused with `400 invalid_relay_status`, and an out-of-range value or a `null`
member with `400 malformed_relay_status`. `ReportRelayStatus` checks none of
this and sends the request as passed. The server anchors `BoundSeconds` on its
receive time, so plexd builds a fresh request for every attempt.

**RelayStatusResponse** (`200 OK`)

| Field        | Type        | JSON Tag        | Description                                    |
|--------------|-------------|-----------------|------------------------------------------------|
| `AcceptedAt` | `time.Time` | `"accepted_at"` | Server receive time `BoundSeconds` was anchored on |

**Constants**

| Constant                     | Value             | Description                                          |
|------------------------------|-------------------|------------------------------------------------------|
| `RelayStateRunning`          | `"running"`       | The relay socket is bound on `ListenPort`            |
| `RelayStateStopped`          | `"stopped"`       | The relay does not run: the pull does not enable it, names a `listen_port` outside 1..65535, or plexd stops it because it shuts down |
| `RelayStateBindFailed`       | `"bind_failed"`   | The relay socket could not be bound on `ListenPort`  |
| `RelayStateNotConsented`     | `"not_consented"` | The pull enables a relay that `bridge.relay_enabled` does not consent to |
| `MaxRelayStatusBoundSeconds` | `315360000`       | The contract's ceiling on `bound_seconds`, 3650 days |

## Uplink Status

### `PUT /v1/nodes/{node_id}/uplink-status`

The state of the node's uplink listener. See
[Control Plane API Endpoints](api-endpoints.md#put-uplink-status) for the wire
examples and error taxonomy, and
[The Status Report](../networking/uplink-node.md#the-status-report) for when
plexd sends it.

**UplinkStatusRequest**

| Field          | Type       | JSON Tag                    | Description                                    |
|----------------|------------|-----------------------------|------------------------------------------------|
| `State`        | `string`   | `"state"`                   | One of the `UplinkState*` constants            |
| `ListenPort`   | `int`      | `"listen_port,omitempty"`   | The listener's TCP port, 1..65535; set for `running` and `bind_failed`, left 0 and so omitted otherwise |
| `BoundSeconds` | `*int64`   | `"bound_seconds,omitempty"` | Whole seconds since the listener was bound, 0 to `MaxRelayStatusBoundSeconds`; set for `running`. A pointer for the reason `RelayStatusRequest.BoundSeconds` is one |
| `Fingerprint`  | `string`   | `"fingerprint,omitempty"`   | SHA-256 of the listener key's public key in PKIX DER, 44 characters of padded standard base64; set for `running` |
| `Addresses`    | `[]string` | `"addresses,omitempty"`     | The 1 to 8 IP addresses the listener is reachable on; set for `running` |

`ReportUplinkStatus` checks none of the rules and sends the request as passed.
The server anchors `BoundSeconds` on its receive time, so plexd builds a fresh
request for every attempt.

**UplinkStatusResponse** (`200 OK`)

| Field        | Type        | JSON Tag        | Description                                    |
|--------------|-------------|-----------------|------------------------------------------------|
| `AcceptedAt` | `time.Time` | `"accepted_at"` | Server receive time `BoundSeconds` was anchored on |

**Constants**

| Constant                  | Value             | Description                                          |
|---------------------------|-------------------|------------------------------------------------------|
| `UplinkStateRunning`      | `"running"`       | The listener is bound on `ListenPort` and serves     |
| `UplinkStateStopped`      | `"stopped"`       | The listener does not run: the pull names no role, the TLS key is unusable, or plexd shuts down |
| `UplinkStateBindFailed`   | `"bind_failed"`   | The listener could not be bound on `ListenPort`      |
| `UplinkStateNotConsented` | `"not_consented"` | The pull names a role that `uplink.enabled: false` does not consent to |

## Uplink Access Key

### `GET /v1/nodes/{node_id}/uplinks/{uplink_node_id}/access-keys/{key_id}`

**UplinkAccessKeyEnvelope**

The secret of an uplink access key, sealed under the calling node's NSK with
AES-256-GCM. Like `EdgePSKEnvelope` it carries no JSON tags. `Data` is key
material and is never logged. See
[Control Plane API Endpoints](api-endpoints.md#get-uplink-access-key) for the
additional authenticated data.

| Field  | Type     | Source                                       | Description                                          |
|--------|----------|----------------------------------------------|------------------------------------------------------|
| `Data` | `[]byte` | Response body (`application/octet-stream`)   | `<12-byte nonce> \|\| <secret + 16-byte GCM tag>`, `MinUplinkAccessKeyEnvelopeSize` to `MaxUplinkAccessKeyEnvelopeSize` bytes |
| `Name` | `string` | `X-Plexsphere-Uplink-Access-Key-Name` header | The key's name; required |

**Constants**

| Constant                         | Value | Description                                    |
|----------------------------------|-------|------------------------------------------------|
| `MinUplinkAccessKeyEnvelopeSize` | `60`  | 12-byte nonce, 32-byte secret, 16-byte GCM tag  |
| `MaxUplinkAccessKeyEnvelopeSize` | `284` | 12-byte nonce, 256-byte secret, 16-byte GCM tag |

## Agent Settings Status

### `PUT /v1/nodes/{node_id}/agent-settings-status`

What the node did with the `agent_settings` block of its pull, key by key. See
[Control Plane API Endpoints](api-endpoints.md#put-agent-settings-status) for
the wire example and the error taxonomy, and
[The report](agent-settings.md#the-report) for when plexd sends it.

**AgentSettingsStatusRequest**

The control plane decodes the body with unknown members refused, so the struct
carries the contract's members and nothing else.

| Field      | Type                        | JSON Tag                 | Description                                    |
|------------|-----------------------------|--------------------------|------------------------------------------------|
| `Revision` | `*string`                   | `"revision,omitempty"`   | The revision of the block the report answers, 64 lowercase hex characters; `nil` while the node processed no block |
| `Accepts`  | `bool`                      | `"accepts"`              | `false` when the host refuses every delivered setting (`agent_settings.accept: false`) |
| `Settings` | `[]AgentSettingReportEntry` | `"settings"`             | 0 to 8 entries, each key at most once. `ReportAgentSettingsStatus` sends a `nil` `Settings` as `[]`, on a copy |

**AgentSettingReportEntry**

| Field    | Type      | JSON Tag              | Description                                    |
|----------|-----------|-----------------------|------------------------------------------------|
| `Key`    | `string`  | `"key"`               | The setting key: `log_level`, `heartbeat_interval`, `reconcile_interval`, `proxy`, `uplink_choice`, `discovery_enabled`, `stun_servers` or `ntp_servers` |
| `Source` | `string`  | `"source"`            | Where the value in force comes from: `default`, `local` or `control_plane` |
| `State`  | `string`  | `"state"`             | What the node did with the key's delivered value: `not_delivered`, `applied`, `pinned`, `refused`, `invalid`, `failed` or `rolled_back`. The contract's `pending_restart` is never sent, because every key applies while plexd runs |
| `Value`  | `*string` | `"value,omitempty"`   | The value in force, at most 1024 bytes: a level's name, an interval as a Go duration of whole seconds, `true` or `false`, node ids joined by commas, or STUN or NTP servers joined by commas. `nil` leaves it out; `proxy` never carries one, and `ntp_servers` none while no list is in force |
| `Detail` | `string`  | `"detail,omitempty"`  | Why, for `invalid`, `failed` and `rolled_back` only: at most 256 bytes without a control character |

The api types carry the source and the state as plain strings.
`internal/agentsettings` names them: `Source` with `SourceDefault`,
`SourceLocal` and `SourceControlPlane`, and `State` with `StateNotDelivered`,
`StateApplied`, `StatePinned`, `StateRefused`, `StateInvalid`, `StateFailed`
and `StateRolledBack`. `ReportAgentSettingsStatus` checks none of the
contract's rules and sends the request as passed; the manager builds only
reports within them.

**AgentSettingsStatusResponse** (`200 OK`)

| Field        | Type        | JSON Tag        | Description                                    |
|--------------|-------------|-----------------|------------------------------------------------|
| `AcceptedAt` | `time.Time` | `"accepted_at"` | The time the control plane accepted the report |

## Proxy Password

### `GET /v1/nodes/{node_id}/proxy-passwords/{password_id}`

`FetchProxyPassword` returns the body as a `[]byte`, without a type of its own:
the password of a delivered proxy, sealed under the calling node's NSK with
AES-256-GCM, `<12-byte nonce> || <password + 16-byte GCM tag>`. It is key
material and is never logged. See
[Control Plane API Endpoints](api-endpoints.md#get-proxy-password) for the
additional authenticated data. A `200` whose body is outside the bounds below
returns an error that wraps `ErrProxyPasswordEnvelope`
(`api: fetch proxy password: malformed envelope`), and no error quotes the
body.

**Constants**

| Constant                       | Value | Description                                      |
|--------------------------------|-------|--------------------------------------------------|
| `MinProxyPasswordEnvelopeSize` | `29`  | 12-byte nonce, 1-byte password, 16-byte GCM tag   |
| `MaxProxyPasswordEnvelopeSize` | `284` | 12-byte nonce, 256-byte password, 16-byte GCM tag |

## Uplink Paths

These types carry the routes a node reaches the control plane on: a proxy that
replaces the configured one on route 0, and the uplink Nodes. They are not on
the wire; see
[Paths to the Control Plane](control-plane-client.md#paths-to-the-control-plane).

**ProxyOverride**

An HTTP proxy for route 0 that takes the place of the local configuration's,
as the `proxy` member of the `agent_settings` block delivers one. The agent
settings manager builds it from the member and the opened password, checks it
with `(*ControlPlane).CheckProxy` and applies it with
`(*ControlPlane).SetProxy`. See
[A proxy set while the client runs](control-plane-client.md#setproxy).

| Field      | Type     | Description                                         |
|------------|----------|-----------------------------------------------------|
| `URL`      | `string` | An `http` or `https` URL of at most 512 bytes with a host and without a path, a query or a fragment. It may name a user and never a password |
| `CABundle` | `[]byte` | At most 6144 bytes of PEM certificates the client trusts for an `https` proxy beside the system roots, never for the control plane; `nil` trusts the system roots alone |
| `Password` | `string` | Presented with the URL's user as `Proxy-Authorization: Basic`; empty presents none. A secret, never logged |

**UplinkConfig**

An entry of `api.uplinks` (`Config.Uplinks`), with YAML tags. See
[Uplink Nodes](configuration.md#uplink-nodes) for the bounds and the errors.

| Field         | Type                     | YAML Tag        | Description                                         |
|---------------|--------------------------|-----------------|-----------------------------------------------------|
| `NodeID`      | `string`                 | `node_id`       | The uplink Node's id, a UUID in either letter case |
| `Addresses`   | `[]string`               | `addresses`     | 1 to `MaxUplinkAddresses` (8) IP literals or host names, dialed in order |
| `Port`        | `int`                    | `port`          | The listener's TCP port |
| `Priority`    | `*int`                   | `priority`      | 0 to 65535; `nil` means `DefaultUplinkPriority` (100) |
| `Fingerprint` | `string`                 | `fingerprint`   | The SHA-256 of the listener key's SubjectPublicKeyInfo, padded standard base64, 44 characters |
| `AccessKey`   | `*UplinkAccessKeyConfig` | `access_key`    | `Name` and `SecretFile` of the key to present, `nil` for none |

`MaxUplinks` (16) bounds the list. `ParseUplinkFingerprint` decodes a
fingerprint, `ValidUplinkAddress` checks an address,
`ValidUplinkAccessKeySecret` checks a secret, 32 to 256 bytes of 0x21 to 0x7E,
and `ReadUplinkAccessKeySecretFile` reads one from a file without its trailing
line ends. The serving side's `uplink.access_keys` uses the last two as well.

**UplinkRoute**

An uplink Node as the client ranks it, from `api.uplinks`, from the pull's
list, which `plexd up` passes to `SetUplinks`, or from a `Discoverer`.

| Field         | Type       | Description                                         |
|---------------|------------|-----------------------------------------------------|
| `NodeID`      | `string`   | The uplink Node's lowercase id |
| `Addresses`   | `[]string` | 1 to 8 addresses, tried in order |
| `Port`        | `int`      | The listener's TCP port |
| `Priority`    | `int`      | Lower first |
| `Fingerprint` | `[32]byte` | The pinned SHA-256 of the listener key's SubjectPublicKeyInfo |
| `KeyName`     | `string`   | The access key's name; empty sends no `Proxy-Authorization` |
| `KeySecret`   | `string`   | The access key's secret; never logged |
| `Local`       | `bool`     | From `api.uplinks` rather than the pull |
| `Retained`    | `bool`     | Kept while it is the active route although the pull no longer lists it usable; ranked only while active |
| `Discovered`  | `string`   | `dns` or `mdns` for a route a `Discoverer` found, empty for a local or pull route. A discovered route and a local or pull route for one uplink Node are two routes |

**Discoverer**

```go
type Discoverer interface {
    Discover(ctx context.Context, controlPlane string) []UplinkRoute
}
```

Finds uplink Nodes on the site's network for the control plane at
`controlPlane`, the `host:port` the client dials, in the order they are to be
tried. The client calls it when a discovery is due, with a context that ends
after `discoveryTimeout` (5 s), and ignores a returned route without
`Discovered`. `(*ControlPlane).SetDiscoverer(d Discoverer)` sets it. `nil`
removes it and drops the routes its runs found, and the client ranks its
routes again without them. `*dnssd.Discoverer` implements it with DNS-SD and
mDNS. See [Discovery](control-plane-client.md#discovery).

**DiscoveryConfig**

The `api.discovery` block (`Config.Discovery`), with YAML tags. See
[Uplink discovery](configuration.md#uplink-discovery).

| Field     | Type    | YAML Tag  | Description                                         |
|-----------|---------|-----------|-----------------------------------------------------|
| `Enabled` | `*bool` | `enabled` | `false` turns the discovery of uplink Nodes off; `nil` means on. An explicit `true` is refused beside `TLSInsecureSkipVerify` and with a `BaseURL` that is not `https` |

`(DiscoveryConfig).IsEnabled() bool` reports whether `Enabled` is `nil` or
`true`. `(*Config).DiscoveryPossible() bool` reports whether the client can
discover at all, whether or not discovery is enabled: an `https` `BaseURL` and
no `TLSInsecureSkipVerify`. `(*Config).DiscoveryActive() bool` reports whether
the client discovers: `IsEnabled()` and `DiscoveryPossible()`. `plexd up`
hands `DiscoveryPossible()` to the agent settings manager as
`Local.DiscoveryPossible`, which refuses a delivered `discovery_enabled: true`
on a client that cannot discover, and
`buildUplinkDiscoverer` builds a discoverer only when its `enabled` argument is
set and `DiscoveryPossible()` holds.

**UplinkError**

The failure of one dial to an uplink listener, with `NodeID`, `Address` (the
`host:port` dialed), `Target` (the CONNECT's `host:port`), `StatusCode` (set
when the listener refused the CONNECT) and `Err` (the cause of any other
failure, `ErrUplinkPinMismatch` for a key that does not match the pin). See
[Error Types](control-plane-client.md#error-types).

**uplink.SealedAccessKey**

An access key as the [stored state](reconciliation.md#stored-state) keeps it,
with JSON tags.

| Field          | Type     | JSON Tag         | Description                                         |
|----------------|----------|------------------|-----------------------------------------------------|
| `UplinkNodeID` | `string` | `"uplink_node_id"` | The uplink Node the key is for |
| `KeyID`        | `string` | `"key_id"`       | The key's id |
| `Name`         | `string` | `"name"`         | The key's name |
| `Envelope`     | `[]byte` | `"envelope"`     | The `UplinkAccessKeyEnvelope.Data` as the fetch served it, still sealed under the NSK; base64 in JSON |

## Ingress Status

### `PUT /v1/nodes/{node_id}/ingress-status`

Whether a bridge's local configuration serves public ingress, which the control
plane reads to refuse an ingress rule that no listener would serve, and the
state of each ingress rule, on a rule with `client_auth` whether the bridge
verifies its clients and the last client it refused per reason. The control
plane keeps the latest state per node and never ages it, and each report
replaces the rule entries of the one before.
The handler decodes with unknown members refused, of the report and of each
entry. See [Control Plane API Endpoints](api-endpoints.md#ingress-status) for
the wire example and error taxonomy, and
[Public Ingress](../bridge/public-ingress.md#ingress-status-report) for how
plexd derives the state and each entry.

**IngressStatusRequest**

| Field   | Type                  | JSON Tag            | Description                              |
|---------|-----------------------|---------------------|------------------------------------------|
| `State` | `string`              | `"state"`           | One of the `IngressState*` constants     |
| `Rules` | `[]IngressStatusRule` | `"rules,omitempty"` | One entry per reported rule, in the order of the pull, at most `MaxIngressStatusRules`; nil omits the member, which reads as no entries |

**IngressStatusRule**, the control plane's `IngressStatusReportRule`. Each
member after `Listener` is sent exactly when the facet before it calls for it,
and `omitempty` drops an empty one, so a caller leaves every member it must not
send empty:

| Field               | Type     | JSON Tag                        | Description |
|---------------------|----------|---------------------------------|-------------|
| `ID`                | `string` | `"id"`                          | The rule's `id` from the pull, a UUID other than the zero UUID |
| `Listener`          | `string` | `"listener"`                    | One of the `IngressListener*` constants |
| `ListenerReason`    | `string` | `"listener_reason,omitempty"`   | A reason token; exactly when `Listener` is `not_listening` |
| `Certificate`       | `string` | `"certificate,omitempty"`       | One of the `IngressCertificate*` constants; exactly when `Listener` is `listening` |
| `CertificateReason` | `string` | `"certificate_reason,omitempty"` | A reason token; exactly when `Certificate` is `not_ready` |
| `Dial`              | `string` | `"dial,omitempty"`              | One of the `IngressDial*` constants; exactly when `Listener` is `listening` |
| `DialReason`        | `string` | `"dial_reason,omitempty"`       | A reason token; exactly when `Dial` is `failed` |
| `DialAgeSeconds`    | `*int64` | `"dial_age_seconds,omitempty"`  | Whole seconds from the dial to the report, 0 to `MaxIngressStatusDialAgeSeconds`; exactly when `Dial` is `succeeded` or `failed`. A pointer, because 0 is a valid age |
| `Targets`           | `[]IngressStatusTarget` | `"targets,omitempty"` | At most `MaxIngressStatusTargets` entries, one per target of the rule, only beside a `Listener` of `listening`; nil omits the member, which reads as no entries |
| `ClientAuthEnforced` | `bool` | `"client_auth_enforced,omitempty"` | The bridge verifies every client of the rule against its client authorities, or serves no client of the rule. `true` only beside a `Listener` of `listening`, and sent only for a rule whose pull entry carries `client_auth`; `false` omits the member, which the contract reads as `false` |
| `ClientRefusals` | `[]IngressStatusClientRefusal` | `"client_refusals,omitempty"` | At most `MaxIngressStatusClientRefusals` entries, one per reason, only beside a `ClientAuthEnforced` of `true`; nil omits the member, which reads as no entries. plexd sends at most four, one per refusal reason it knows |

**IngressStatusTarget**, the control plane's `IngressStatusReportRuleTarget`:
the target as the pull names it and the last dial the bridge made to it.
`DialReason` is sent exactly when `Dial` is `failed`, and `DialAgeSeconds`
exactly when `Dial` is `succeeded` or `failed`. No two entries of one rule name
the same `NodeID` and `Port`:

| Field            | Type     | JSON Tag                       | Description |
|------------------|----------|--------------------------------|-------------|
| `NodeID`         | `string` | `"node_id"`                    | The target's `node_id` from the pull, a UUID other than the zero UUID |
| `Port`           | `int`    | `"port"`                       | The target's `port` from the pull, 1 to 65535 |
| `Dial`           | `string` | `"dial"`                       | One of the `IngressDial*` constants |
| `DialReason`     | `string` | `"dial_reason,omitempty"`      | A reason token; exactly when `Dial` is `failed` |
| `DialAgeSeconds` | `*int64` | `"dial_age_seconds,omitempty"` | Whole seconds from the last dial to the target to the report, 0 to `MaxIngressStatusDialAgeSeconds`; exactly when `Dial` is `succeeded` or `failed` |

**IngressStatusClientRefusal**, the control plane's
`IngressStatusReportRuleClientRefusal`: the last client the bridge refused for
one reason. No two entries of one rule name the same `Reason`:

| Field        | Type     | JSON Tag        | Description |
|--------------|----------|-----------------|-------------|
| `Reason`     | `string` | `"reason"`      | A reason token: `no_certificate`, `unknown_authority`, `certificate_expired` or `certificate_invalid` |
| `AgeSeconds` | `int64`  | `"age_seconds"` | Whole seconds from the refusal to the report, 0 to `MaxIngressStatusRefusalAgeSeconds`. The contract requires the member, and 0 is a valid age, so it has no `omitempty` |

The `Targets` and `ClientRefusals` slices make a rule entry incomparable with
`==`, so the reporter compares two entries member by member, the dial ages of
the rule and of its targets and the client refusals ignored, so a refusal
alone sends nothing, while a change of `ClientAuthEnforced` counts.

A missing, `null` or unknown state, an unknown member, data after the report,
more than `MaxIngressStatusRules` entries, and an entry with a malformed id or
a value outside its member's rule answer `400 malformed_ingress_status`, and so
do more than `MaxIngressStatusTargets` target entries and a target entry with a
malformed `node_id` or a value outside its member's rule. A
`client_auth_enforced` that is not a boolean, a `client_refusals` that is not
an array or holds more than `MaxIngressStatusClientRefusals` entries, and a
refusal entry that is not an object, carries an unknown member, or whose
`reason` is not a reason token or whose `age_seconds` is outside its range
answer `400 malformed_ingress_status` too. An opted-out report with entries, a
repeated id, an entry that breaks the presence rules, target entries on a rule
that is not listening, a target entry that breaks the presence rules, two
target entries of one rule with the same `node_id` and `port`, a
`client_auth_enforced` of `true` on a rule that is not listening, refusal
entries on a rule without a `client_auth_enforced` of `true`, and two refusal
entries of one rule with the same `reason` answer `400 invalid_ingress_status`.
`ReportIngressStatus` checks none of this and sends the request as passed.

**IngressStatusResponse** (`200 OK`)

| Field        | Type        | JSON Tag        | Description                    |
|--------------|-------------|-----------------|--------------------------------|
| `AcceptedAt` | `time.Time` | `"accepted_at"` | Server receive time of the report |

**Constants**

| Constant               | Value         | Description                                          |
|------------------------|---------------|------------------------------------------------------|
| `IngressStateEnabled`  | `"enabled"`   | The bridge's local configuration serves the public ingress rules the state pull enables: `bridge.ingress_enabled` is absent or `true` |
| `IngressStateOptedOut` | `"opted_out"` | The bridge's local configuration, `bridge.ingress_enabled: false`, rules public ingress out: it opens no listener for a rule whatever the pull says. The desktop relay's TLS port has its own switch, `bridge.desktop_relay_enabled` |
| `IngressListenerListening` | `"listening"` | The rule's listen port is bound |
| `IngressListenerNotListening` | `"not_listening"` | The bridge does not listen for the rule; `ListenerReason` says why |
| `IngressCertificateNotRequired` | `"not_required"` | A `passthrough` rule, which needs no certificate at the bridge |
| `IngressCertificateReady` | `"ready"` | A `terminate` or `acme` rule whose certificate is in place |
| `IngressCertificateNotReady` | `"not_ready"` | A `terminate` or `acme` rule without its certificate; `CertificateReason` says why |
| `IngressDialNone` | `"none"` | On a rule entry, the bridge has not dialled a target of the rule for a client yet, or, for a `udp` rule, not sent a client's datagram yet; on a target entry, the bridge has not dialled the target yet |
| `IngressDialSucceeded` | `"succeeded"` | On a rule entry, a target took the rule's last unit; on a target entry, the last dial reached the target |
| `IngressDialFailed` | `"failed"` | On a rule entry, no target took the rule's last unit; on a target entry, the last dial to the target failed. `DialReason` says why |
| `MaxIngressStatusRules` | `1024` | The most entries one report carries |
| `MaxIngressStatusDialAgeSeconds` | `2147483647` | The ceiling of `dial_age_seconds`, the largest signed 32-bit integer |
| `MaxIngressStatusTargets` | `8` | The most target entries one rule entry carries, the most targets a rule holds |
| `MaxIngressStatusClientRefusals` | `8` | The contract's ceiling on the refusal entries of one rule entry |
| `MaxIngressStatusRefusalAgeSeconds` | `2147483647` | The ceiling of a refusal's `age_seconds`, the largest signed 32-bit integer |

**Validators**

| Function | Description |
|----------|-------------|
| `ValidIngressRuleID(s string) bool` | `s` is a UUID in canonical form, groups of 8, 4, 4, 4 and 12 hex digits in either case joined by hyphens, other than the zero UUID. Written by hand: `github.com/google/uuid` stays an indirect dependency |
| `ValidIngressTargetNodeID(s string) bool` | `s` is a `node_id` the control plane accepts in a target entry: a UUID in canonical form other than the zero UUID, as `ValidIngressRuleID` checks it |
| `ValidIngressReason(s string) bool` | `s` matches `^[a-z][a-z0-9_]{0,62}$` |

## User Access Status

### `PUT /v1/nodes/{node_id}/user-access-status`

Whether a bridge's local configuration serves user access, which the control
plane reads to refuse a provider or a device that no bridge would serve, and
whether each user access provider of its pull is up. The control plane keeps
the latest state per node and never ages it, and each report replaces the
provider entries of the one before. The control plane's side is
[plexsphere/plexsphere#1108](https://github.com/plexsphere/plexsphere/pull/1108).
See [Control Plane API Endpoints](api-endpoints.md#user-access-status) for the
wire example and error taxonomy, and
[User Access Integration](../bridge/user-access-integration.md#user-access-status-report)
for how plexd derives the state and each entry.

**UserAccessStatusRequest**

| Field       | Type                         | JSON Tag                | Description |
|-------------|------------------------------|-------------------------|-------------|
| `State`     | `string`                     | `"state"`               | One of the `UserAccessState*` constants |
| `Providers` | `[]UserAccessStatusProvider` | `"providers,omitempty"` | One entry per reported provider, in the order of the pull, at most `MaxUserAccessStatusProviders`; nil omits the member, which reads as no entries |

**UserAccessStatusProvider**, the control plane's
`UserAccessStatusReportProvider`. `Reason` is sent exactly when `Health` is
`down`; `PublicKey` and `ConnectedDevices` only when it is `up`, and plexd sends
both for a `wireguard` provider that is up and neither for a `tailscale` or
`netbird` one. `omitempty` drops an empty member, so a caller leaves every
member it must not send empty:

| Field              | Type     | JSON Tag                         | Description |
|--------------------|----------|----------------------------------|-------------|
| `ID`               | `string` | `"id"`                           | The provider's `id` from the pull, a UUID other than the zero UUID |
| `Health`           | `string` | `"health"`                       | One of the `UserAccessHealth*` constants |
| `Reason`           | `string` | `"reason,omitempty"`             | A reason token of the grammar `^[a-z][a-z0-9_]{0,62}$`; exactly when `Health` is `down` |
| `PublicKey`        | `string` | `"public_key,omitempty"`         | The public key of a `wireguard` provider's interface: 44 characters of standard base64 that decode to 32 bytes |
| `ConnectedDevices` | `*int`   | `"connected_devices,omitempty"`  | The provider's devices whose latest WireGuard handshake is at most 180 s old, 0 to 1024. A pointer, because 0 is a valid count: a nil pointer omits the member, a pointer to 0 sends `"connected_devices":0` |

A missing, `null` or unknown state, an unknown member, data after the report,
more than `MaxUserAccessStatusProviders` entries, an entry with a malformed id
or a value outside its member's rule, and an entry that breaks the presence
rules answer `400 malformed_user_access_status`; an opted-out report with
entries and a repeated id answer `400 invalid_user_access_status`. A body over
64 KiB answers `413 user_access_status_body_too_large`.
`ReportUserAccessStatus` checks none of this and sends the request as passed.

**UserAccessStatusResponse** (`200 OK`)

| Field        | Type        | JSON Tag        | Description                    |
|--------------|-------------|-----------------|--------------------------------|
| `AcceptedAt` | `time.Time` | `"accepted_at"` | Server receive time of the report |

**Constants**

| Constant | Value | Description |
|---|---|---|
| `UserAccessStateEnabled` | `"enabled"` | The bridge's local configuration serves the user access providers the state pull enables: `bridge.user_access_enabled` is absent or `true` |
| `UserAccessStateOptedOut` | `"opted_out"` | The bridge's local configuration, `bridge.user_access_enabled: false`, rules user access out: it serves no provider whatever the pull says |
| `UserAccessHealthUp` | `"up"` | The bridge serves the provider and, when it declares `FeatureUserAccessPolicy`, applies the provider's current `Rules` |
| `UserAccessHealthDown` | `"down"` | The bridge does not serve the provider; `Reason` says why |
| `MaxUserAccessStatusProviders` | `256` | The most entries one report carries; a bridge with more reports the first ones in the order of the pull |

The reason tokens plexd sends, and what each means, are listed in
[Reasons](../bridge/user-access-integration.md#reasons).
`ValidUserAccessProviderID` checks an entry's id (see `UserAccessProvider`
under [State](#state)).

**Client and classifier**

| Function | Description |
|---|---|
| `(*ControlPlane).ReportUserAccessStatus(ctx, nodeID string, req UserAccessStatusRequest) (*UserAccessStatusResponse, error)` | Sends `PUT /v1/nodes/{node_id}/user-access-status` with the request as JSON and returns the receipt. It path-escapes the node ID and validates nothing |
| `IsUserAccessStatusNotServed(err error) bool` | True for an `*APIError` with status `404` and any code but `user_access_status_node_gone`, and for a `501` carrying `user_access_status_not_provisioned`: the control plane does not serve the operation. False for everything else, a `404 user_access_status_node_gone` included |

## Site-to-Site Status

### `PUT /v1/nodes/{node_id}/site-to-site-status`

Whether a bridge's local configuration serves site-to-site tunnels, which the
control plane reads to refuse a tunnel no bridge would serve, and whether each
tunnel of its pull is up and answered by its remote site. The control plane
keeps the latest state per node and never ages it, and each report replaces the
tunnel entries of the one before. The control plane's side is
[plexsphere/plexsphere#1109](https://github.com/plexsphere/plexsphere/pull/1109).
See [Control Plane API Endpoints](api-endpoints.md#site-to-site-status) for the
wire example and error taxonomy, and
[Site-to-Site VPN](../bridge/site-to-site-vpn.md) for how plexd derives the
state and each entry.

**SiteToSiteStatusRequest**

| Field     | Type                       | JSON Tag              | Description |
|-----------|----------------------------|-----------------------|-------------|
| `State`   | `string`                   | `"state"`             | One of the `SiteToSiteState*` constants |
| `Tunnels` | `[]SiteToSiteStatusTunnel` | `"tunnels,omitempty"` | One entry per reported tunnel, in the order of the pull, at most `MaxSiteToSiteStatusTunnels`; nil omits the member, which reads as no entries |

**SiteToSiteStatusTunnel**, the control plane's
`SiteToSiteStatusReportTunnel`. `Reason` is sent exactly when `Health` is
`down`, `Established` exactly when it is `up`, and `PublicKey` only when it is
`up`: plexd sends it for a `wireguard` tunnel that is up and never for an
`ipsec` or `openvpn` one. `omitempty` drops an empty member, so a caller leaves
every member it must not send empty, and `Established` nil:

| Field         | Type     | JSON Tag                  | Description |
|---------------|----------|---------------------------|-------------|
| `ID`          | `string` | `"id"`                    | The tunnel's `id` from the pull, a UUID other than the zero UUID |
| `Health`      | `string` | `"health"`                | One of the `SiteToSiteHealth*` constants |
| `Reason`      | `string` | `"reason,omitempty"`      | A reason token of the grammar `^[a-z][a-z0-9_]{0,62}$`; exactly when `Health` is `down` |
| `Established` | `*bool`  | `"established,omitempty"` | Whether the remote site answers: for a `wireguard` tunnel the latest handshake with the remote peer is at most 180 s old, for an `ipsec` tunnel the IKE and child security associations stand, and for an `openvpn` tunnel the peer is connected. A pointer, because `false` is a value the contract requires on a tunnel that is up: a nil pointer omits the member, a pointer to `false` sends `"established":false` |
| `PublicKey`   | `string` | `"public_key,omitempty"`  | The public key of a `wireguard` tunnel's interface: 44 characters of standard base64 that decode to 32 bytes |

A missing, `null` or unknown state, an unknown member, data after the report,
more than `MaxSiteToSiteStatusTunnels` entries, an entry with a malformed id or
a value outside its member's rule, and an entry that breaks the presence rules
answer `400 malformed_site_to_site_status`; an opted-out report with entries
and a repeated id answer `400 invalid_site_to_site_status`. A body over 64 KiB
answers `413 site_to_site_status_body_too_large`. `ReportSiteToSiteStatus`
checks none of this and sends the request as passed.

**SiteToSiteStatusResponse** (`200 OK`)

| Field        | Type        | JSON Tag        | Description                    |
|--------------|-------------|-----------------|--------------------------------|
| `AcceptedAt` | `time.Time` | `"accepted_at"` | Server receive time of the report |

**Constants**

| Constant | Value | Description |
|---|---|---|
| `SiteToSiteStateEnabled` | `"enabled"` | The bridge's local configuration serves the site-to-site tunnels the state pull enables: `bridge.site_to_site_enabled` is absent or `true` |
| `SiteToSiteStateOptedOut` | `"opted_out"` | The bridge's local configuration, `bridge.site_to_site_enabled: false`, rules site-to-site tunnels out: it serves no tunnel whatever the pull says |
| `SiteToSiteHealthUp` | `"up"` | The bridge serves the tunnel |
| `SiteToSiteHealthDown` | `"down"` | The bridge does not serve the tunnel; `Reason` says why |
| `MaxSiteToSiteStatusTunnels` | `256` | The most entries one report carries; a bridge with more reports the first ones in the order of the pull |

The reason tokens plexd sends, and what each means, are listed on
[Site-to-Site VPN](../bridge/site-to-site-vpn.md); besides the contract's,
plexd sends `invalid_tunnel`, `setup_failed` and `key_unavailable`, which the
control plane stores as it stores any token of the grammar.
`ValidSiteToSiteTunnelID` checks an entry's id (see `SiteToSiteTunnel` under
[State](#state)).

**Client and classifier**

| Function | Description |
|---|---|
| `(*ControlPlane).ReportSiteToSiteStatus(ctx, nodeID string, req SiteToSiteStatusRequest) (*SiteToSiteStatusResponse, error)` | Sends `PUT /v1/nodes/{node_id}/site-to-site-status` with the request as JSON and returns the receipt. It path-escapes the node ID and validates nothing |
| `IsSiteToSiteStatusNotServed(err error) bool` | True for an `*APIError` with status `404` and any code but `site_to_site_status_node_gone`, and for a `501` carrying `site_to_site_status_not_provisioned`: the control plane does not serve the operation. False for everything else, a `404 site_to_site_status_node_gone` included |

## Policy Status

### `PUT /v1/nodes/{node_id}/policy-status`

What the node did with the policy block of its pulls: what it enforces, the
ruleset it applied, the ruleset its latest apply failed on and why, and what its
default deny dropped. The handler decodes with unknown members refused. See
[Control Plane API Endpoints](api-endpoints.md#policy-status) for the wire
examples and error taxonomy, and
[Policy status report](../networking/network-policy.md#policy-status-report)
for how plexd builds the report.

**PolicyStatusRequest**

| Field         | Type                    | JSON Tag                 | Description                                    |
|---------------|-------------------------|--------------------------|------------------------------------------------|
| `Enforcement` | `string`                | `"enforcement"`          | One of the `PolicyEnforcement*` constants      |
| `Applied`     | `*PolicyStatusApplied`  | `"applied,omitempty"`    | The ruleset the node applied last; nil while it applied none since plexd started |
| `Rejected`    | `*PolicyStatusRejected` | `"rejected,omitempty"`   | The ruleset the node's latest apply failed on; nil when the latest apply did not fail |
| `Drops`       | `*PolicyStatusDrops`    | `"drops,omitempty"`      | The default deny's counters; nil when the firewall backend does not count drops |

**PolicyStatusApplied**

| Field         | Type                  | JSON Tag                 | Description                                    |
|---------------|-----------------------|--------------------------|------------------------------------------------|
| `Fingerprint` | `string`              | `"fingerprint,omitempty"` | The applied block's fingerprint; empty, and so absent, when the applied pull carried `policy: null` |
| `Revisions`   | `[]PolicyRevisionRef` | `"revisions"`            | The applied block's revisions, at most 4096; `[]` for a `policy: null` pull, never `null` |

**PolicyStatusRejected**

| Field         | Type                  | JSON Tag          | Description                                    |
|---------------|-----------------------|-------------------|------------------------------------------------|
| `Fingerprint` | `string`              | `"fingerprint"`   | The rejected block's fingerprint               |
| `Revisions`   | `[]PolicyRevisionRef` | `"revisions"`     | The rejected block's revisions, at most 4096; never `null` |
| `Reason`      | `string`              | `"reason"`        | Why the apply failed: 1 to 1024 bytes of UTF-8 without control characters |

**PolicyStatusDrops**

| Field     | Type    | JSON Tag    | Description                                    |
|-----------|---------|-------------|------------------------------------------------|
| `Packets` | `int64` | `"packets"` | Packets the default deny dropped since plexd last installed the ruleset, at least 0 |
| `Bytes`   | `int64` | `"bytes"`   | Bytes the default deny dropped since then, at least 0 |

The report covers the `policy` block alone: neither counter holds what a bridge
drops under the `Rules` of a user access provider.

Every member of `PolicyStatusApplied`, `PolicyStatusRejected` and
`PolicyStatusDrops` is required where its block is present, except
`PolicyStatusApplied.Fingerprint`. The control plane refuses a `null`
`revisions` with `400 invalid_policy_status`, so `ReportPolicyStatus` replaces a
nil `Revisions` in `Applied` and in `Rejected` with `[]`, on a copy, and leaves
the caller's request as passed. It checks nothing else. A counter below its
previous report tells the control plane that the count restarted. plexd counts
in `uint64` and caps each counter at `math.MaxInt64` before it sends.

**PolicyStatusResponse** (`200 OK`)

| Field        | Type        | JSON Tag        | Description                                    |
|--------------|-------------|-----------------|------------------------------------------------|
| `AcceptedAt` | `time.Time` | `"accepted_at"` | Server receive time the report is stored with  |
| `Status`     | `string`    | `"status"`      | The policy status the report derives against the ruleset the pull serves: `applied`, `pending`, `rejected` or `not_enforced` |

**Constants**

| Constant                       | Value           | Description                                    |
|--------------------------------|-----------------|------------------------------------------------|
| `PolicyEnforcementEnforcing`   | `"enforcing"`   | The node programs the rulesets it applies, with its default deny after them |
| `PolicyEnforcementDisabled`    | `"disabled"`    | The node's local configuration turned enforcement off (`policy.enabled: false`) |
| `PolicyEnforcementUnavailable` | `"unavailable"` | Enforcement is on, but the node has no firewall backend that can program rules |

## Desktop Status

### `PUT /v1/nodes/{node_id}/desktop-status`

Whether the node serves `desktop` sessions, and in which modes. The control
plane reads the report before it issues such a session, and refuses one for a
node that never reported, that reported `opted_out`, or that does not list the
session's mode. It keeps the latest report per node and never ages it. Its side
is the "Desktop sessions" section of plexsphere's agent contract
(`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere). See
[Control Plane API Endpoints](api-endpoints.md#desktop-status) for the wire
examples, when plexd sends the report, and the error taxonomy.

**DesktopStatusRequest**, the control plane's `DesktopStatusReport`

| Field   | Type       | JSON Tag            | Description                              |
|---------|------------|---------------------|------------------------------------------|
| `State` | `string`   | `"state"`           | One of the `DesktopState*` constants     |
| `Modes` | `[]string` | `"modes,omitempty"` | Each mode the node serves, once, one of the `DesktopMode*` constants; nil, for an opted-out report, omits the member |

An empty body, an unknown member, a member of the wrong JSON type and data after
the report answer `400 malformed_desktop_status_request`. A missing or unknown
state, an unknown or repeated mode, an enabled report without a mode and an
opted-out report with one answer `400 invalid_desktop_status`. A body over 4 KiB
answers `413 desktop_status_body_too_large`. `ReportDesktopStatus` checks none
of this and sends the request as passed.

**DesktopStatusResponse** (`200 OK`)

| Field        | Type        | JSON Tag        | Description                    |
|--------------|-------------|-----------------|--------------------------------|
| `AcceptedAt` | `time.Time` | `"accepted_at"` | Server receive time of the report |

**Constants**

| Constant                   | Value              | Description                                    |
|----------------------------|--------------------|------------------------------------------------|
| `DesktopStateEnabled`      | `"enabled"`        | The node serves desktop sessions in the modes the report lists |
| `DesktopStateOptedOut`     | `"opted_out"`      | The node's operator turned desktop sessions off: `tunnel.enabled` or `tunnel.desktop_sessions_enabled` is `false` |
| `DesktopModeCurrentScreen` | `"current_screen"` | The session shares the screen of whoever sits at the node. plexd reports it beside `new_desktop` |
| `DesktopModeNewDesktop`    | `"new_desktop"`    | The session starts a desktop of its own for the operating system user its target names. plexd reports it beside `current_screen` |

The mode constants are also the values of `SessionTargetDesktop.Mode` (see
[Sessions](#sessions)).

**Client and classifier**

| Function | Description |
|---|---|
| `(*ControlPlane).ReportDesktopStatus(ctx, nodeID string, req DesktopStatusRequest) (*DesktopStatusResponse, error)` | Sends `PUT /v1/nodes/{node_id}/desktop-status` with the request as JSON and returns the receipt. It path-escapes the node ID and validates nothing |
| `IsDesktopStatusNotServed(err error) bool` | True for an `*APIError` with status `404` and any code but `desktop_status_node_gone`: the control plane has no route for the report. False for everything else, a `404 desktop_status_node_gone` and a `501 desktop_status_not_provisioned` included |

## Desktop Relay Status

### `PUT /v1/nodes/{node_id}/desktop-relay-status`

Whether a bridge serves the desktop relay, over UDP and, while its pull carries
`BridgeSnapshot.DesktopRelay`, over TLS. The control plane keeps the latest
report per node, which ages after three heartbeat intervals, and offers a
bridge in the [relay offer](#desktop-relay-offer) only while its report is
fresh and reads `serving`. Its side is the "Desktop relay status" and "The
relay over TLS" parts of the "Desktop sessions" section of plexsphere's agent
contract. See
[Control Plane API Endpoints](api-endpoints.md#desktop-relay-status) for the
wire examples, the cadence and the error taxonomy, and
[Desktop Relay Status Report](../bridge/desktop-relay.md#desktop-relay-status-report)
for the reporter.

**DesktopRelayStatusRequest**, the control plane's `DesktopRelayStatusReport`

| Field     | Type                     | JSON Tag               | Description |
|-----------|--------------------------|------------------------|-------------|
| `State`   | `string`                 | `"state"`              | One of `DesktopRelayServing`, `DesktopRelayBindFailed` and `DesktopRelayOptedOut`; it describes the relay over UDP alone |
| `UDPPort` | `int`                    | `"udp_port,omitempty"` | The relay's UDP port, 1 to 65535, required on `serving` and `bind_failed`. An opted-out report leaves it 0, so `omitempty` drops it exactly where it must be absent |
| `TLS`     | `*DesktopRelayStatusTLS` | `"tls,omitempty"`      | The relay over TLS. The reporter sets it on a `serving` or `bind_failed` report while the pull carries `BridgeSnapshot.DesktopRelay`, never without the block or on `opted_out`; nil leaves the member off. A control plane that predates the relay over TLS refuses the member with `400 malformed_desktop_relay_status_request` |

**DesktopRelayStatusTLS**, the control plane's `DesktopRelayStatusReportTLS`

| Field    | Type     | JSON Tag             | Description |
|----------|----------|----------------------|-------------|
| `Host`   | `string` | `"host"`             | The host of the pull's `desktop_relay` block, an exact DNS host name |
| `Port`   | `int`    | `"port"`             | The TCP port, 1 to 65535, the relay over TLS answers on, or would answer on, at the bridge's public address |
| `State`  | `string` | `"state"`            | One of the `DesktopRelayTLS*` constants |
| `Reason` | `string` | `"reason,omitempty"` | Why the certificate is not ready, a token of the ingress status's `certificate_reason` such as `acme_not_issued`. The control plane accepts it beside `DesktopRelayTLSCertificateNotReady` alone; empty leaves the member off |

An empty body, an unknown member at the top or inside `tls`, a member of the
wrong JSON type and data after the report answer
`400 malformed_desktop_relay_status_request`. A missing or unknown state, a
`udp_port` missing on `serving` or `bind_failed`, outside 1 to 65535 or present
on `opted_out`, a `tls` on `opted_out`, and a `tls` that breaks its own rules
answer `400 invalid_desktop_relay_status`. A body over 4 KiB answers
`413 desktop_relay_status_body_too_large`. `ReportDesktopRelayStatus` checks
none of this and sends the request as passed.

**DesktopRelayStatusResponse** (`200 OK`)

| Field        | Type        | JSON Tag        | Description                    |
|--------------|-------------|-----------------|--------------------------------|
| `AcceptedAt` | `time.Time` | `"accepted_at"` | Server receive time of the report |

**Constants**

| Constant | Value | Description |
|---|---|---|
| `DesktopRelayServing` | `"serving"` | The relay answers TURN over UDP on `UDPPort` |
| `DesktopRelayBindFailed` | `"bind_failed"` | The relay's UDP socket could not be bound on `UDPPort`, so the relay does not answer |
| `DesktopRelayOptedOut` | `"opted_out"` | The bridge's local configuration, `bridge.desktop_relay_enabled: false`, turns the relay off, over UDP and over TLS |
| `DesktopRelayTLSServing` | `"serving"` | The relay answers TURN over TLS on `Port` under a certificate for `Host` |
| `DesktopRelayTLSCertificateNotReady` | `"certificate_not_ready"` | The relay holds no certificate for `Host` yet; `Reason` may say why |
| `DesktopRelayTLSBindFailed` | `"bind_failed"` | The relay could not bind `Port`, among them a port a `tcp` ingress rule without `sni_host` holds |

**Client and classifier**

| Function | Description |
|---|---|
| `(*ControlPlane).ReportDesktopRelayStatus(ctx, nodeID string, req DesktopRelayStatusRequest) (*DesktopRelayStatusResponse, error)` | Sends `PUT /v1/nodes/{node_id}/desktop-relay-status` with the request as JSON and returns the receipt. It path-escapes the node ID and validates nothing |
| `IsDesktopRelayStatusNotServed(err error) bool` | True for an `*APIError` with status `404` and any code but `desktop_relay_status_node_gone`: the control plane has no route for the report, and so offers no relay. False for everything else, a `404 desktop_relay_status_node_gone` and a `501 desktop_relay_status_not_provisioned` included: the reporter keeps its cadence after a `501` as after any other failure |

## Desktop Relay Offer

### `GET /v1/nodes/{node_id}/sessions/{session_id}/desktop-relays`

The bridges whose relay may carry a desktop session's stream to this node, each
with its TURN URLs, the username and its credential. plexd fetches the offer
for each attach of a desktop session before it sends `ready`, and only on a
node that declares `desktop_relay` (`FeatureDesktopRelay`). Its side is "The relay
offer" part of the "Desktop sessions" section of plexsphere's agent contract.
See
[Control Plane API Endpoints](api-endpoints.md#get-v1-nodes-node-id-sessions-session-id-desktop-relays)
for the answers and what plexd does with each.

**DesktopRelayOfferResponse** (`200 OK`), the control plane's `DesktopRelayOfferResponse`

| Field    | Type                  | JSON Tag   | Description |
|----------|-----------------------|------------|-------------|
| `Relays` | `[]DesktopRelayOffer` | `"relays"` | At most two entries; empty when no bridge relays the stream at that moment. The control plane never sends it as `null`, and `FetchDesktopRelays` returns a nil `Relays`, from a `null` or an absent member, as an empty slice |

**DesktopRelayOffer**, the control plane's `DesktopRelayOffer`

One bridge and what admits the stream at its relay. The node hands it on to the
viewer as one ICE server with every URL unchanged, and keeps `NodeID` to name
the bridge in `DesktopActivity.RelayNodeID`. A member the node does not know is
ignored.

| Field        | Type       | JSON Tag       | Description |
|--------------|------------|----------------|-------------|
| `NodeID`     | `string`   | `"node_id"`    | The bridge's node, a peer of the calling node in its pull |
| `URLs`       | `[]string` | `"urls"`       | One `turn:` URL with `?transport=udp` per address of the bridge's public address, IPv4 first and IPv6 in brackets, and, while the bridge serves the relay over TLS, one `turns:` URL with `?transport=tcp` as the last; at most three |
| `Username`   | `string`   | `"username"`   | `1:<expiry>:<session id>:<target node id>`, the same for every entry of one offer. TURN sends it in the clear |
| `Credential` | `string`   | `"credential"` | The TURN password of `Username` at this bridge, the standard padded base64 of an HMAC-SHA256, its own for every entry |

`Credential` is a bearer secret until the session's expiry, and neither the
control plane nor plexd logs it. The types print without it:

| Method | Output |
|---|---|
| `DesktopRelayOffer.LogValue() slog.Value` | A group of `node_id`, `urls` and `username` |
| `DesktopRelayOffer.String() string` | `{NodeID:<id> URLs:[<urls>] Username:<username>}` for `%v`, `%+v` and `%s`, in the layout of `%+v`. fmt calls it for an entry inside a slice too, and so does slog's text handler, which prints a slice of entries through `%+v` |
| `DesktopRelayOffer.GoString() string` | `api.DesktopRelayOffer{NodeID:"<id>", URLs:[]string{...}, Username:"<username>"}` for `%#v`, a Go composite literal that leaves `Credential` out |
| `DesktopRelayOfferResponse.LogValue() slog.Value` | A group of `count` and one member per entry, keyed `0`, `1` and so on, each through `DesktopRelayOffer.LogValue` |

So slog and fmt print an entry, a pointer to one, a slice of entries and a
`DesktopRelayOfferResponse` without the credential. Two shapes still print it:
slog's JSON handler marshals a bare `[]DesktopRelayOffer` with `encoding/json`,
and fmt cannot call `String` on an entry held in an unexported field. Log the
response or an entry, never its `Relays` slice or a struct that holds one.

**Client**

| Function | Description |
|---|---|
| `(*ControlPlane).FetchDesktopRelays(ctx, nodeID, sessionID string) (*DesktopRelayOfferResponse, error)` | Sends `GET /v1/nodes/{node_id}/sessions/{session_id}/desktop-relays` without a body, both IDs path-escaped, and returns the offer with a nil `Relays` made empty. Every answer but `200` is returned as the error. `errors.Is(err, ErrServer)` holds for a `501` too, so a caller that retries a `5xx` leaves `501` out. Neither the call nor the client logs the response body |

## Time Server Status

### `PUT /v1/nodes/{node_id}/time-server-status`

Whether a node the pull marks as a time server answers the time queries of
other machines. See
[Control Plane API Endpoints](api-endpoints.md#put-time-server-status) for the
wire example, the cadence and the error taxonomy, and
[The Status Report](../networking/time-server.md#the-status-report) for the
reporter.

**TimeServerStatusRequest**

| Field   | Type     | JSON Tag  | Description |
|---------|----------|-----------|-------------|
| `State` | `string` | `"state"` | One of the constants below. It is the only member the control plane accepts |

An empty body, an unknown member, a missing or unknown state and data after the
report answer `400 malformed_time_server_status`, and a body over 4 KiB answers
`413 time_server_status_body_too_large`. `ReportTimeServerStatus` checks none of
this and sends the request as passed.

**TimeServerStatusResponse** (`200 OK`)

| Field        | Type        | JSON Tag        | Description                    |
|--------------|-------------|-----------------|--------------------------------|
| `AcceptedAt` | `time.Time` | `"accepted_at"` | Server receive time of the report |

**Constants**

The report names the first of these states that holds.

| Constant | Value | Description |
|---|---|---|
| `TimeServerOptedOut` | `"opted_out"` | The host's configuration, `time_server.enabled: false`, turns serving other machines off |
| `TimeServerNoNTPServers` | `"no_ntp_servers"` | plexd has no list of NTP servers to use |
| `TimeServerBindFailed` | `"bind_failed"` | plexd has a list and could not open UDP port 123 on at least one address of the host |
| `TimeServerUnsynchronised` | `"unsynchronised"` | The port is open, and plexd has no time it trusts |
| `TimeServerServing` | `"serving"` | plexd answers time queries |

**Client and classifier**

| Function | Description |
|---|---|
| `(*ControlPlane).ReportTimeServerStatus(ctx, nodeID string, req TimeServerStatusRequest) (*TimeServerStatusResponse, error)` | Sends `PUT /v1/nodes/{node_id}/time-server-status` with the request as JSON and returns the receipt. It path-escapes the node ID and validates nothing |
| `IsTimeServerStatusNotServed(err error) bool` | True for an `*APIError` with status `404` and any code but `time_server_status_node_gone`: the control plane has no route for the report. False for everything else, a `404 time_server_status_node_gone` and a `501 time_server_status_not_provisioned` included: the reporter keeps its cadence after a `501` as after any other failure |

## Key Rotation

### `POST /v1/keys/rotate`

The server identifies the rotating node from its NSK bearer credential, so the
request carries no node id. The response is a receipt, not a peer list. The
propagated peer changes arrive via the next state pull. With edge PSKs on, plexd
fetches every edge PSK again on that pull from
`GET /v1/nodes/{node_id}/peers/{peer_node_id}/psk` (see [Edge PSK](#edge-psk)).

**KeyRotateRequest**

| Field          | Type     | JSON Tag           | Description                                          |
|----------------|----------|--------------------|-----------------------------------------------------|
| `NewPublicKey` | `string` | `"new_public_key"` | New Curve25519 public key (44-char standard base64) |

**KeyRotateResponse**

| Field            | Type     | JSON Tag             | Description                                |
|------------------|----------|----------------------|--------------------------------------------|
| `RotationID`     | `string` | `"rotation_id"`      | Identifier for this rotation               |
| `KID`            | `string` | `"kid"`              | Key identifier for the rotated material    |
| `WrapKeyVersion` | `int`    | `"wrap_key_version"` | Wrap-key version (monotonic, `>= 0`)       |

## Sessions

The `sessions` block of the state snapshot and the activity records the node posts
back to `POST /v1/nodes/{node_id}/sessions/{session_id}`.

### `sessions` block of `GET /v1/nodes/{node_id}/state`

**NodeStateSession**

One live mediated-access session. The block is **desired state, not a queue**: it
is always present on the wire (`[]` when empty, never `null`). A response that
violates that contract by omitting or nulling the key decodes to a `nil`
`Sessions` pointer, which the tunnel dispatcher leaves alone rather than reading
as an empty block — emptiness tears every live session down, so the two cases
must stay distinguishable. An entry appears when the control plane issues the
session and disappears on revocation or hard expiry — that disappearance *is* the
teardown signal, so there is no revocation callback to answer and no terminal
status to report. A revocation the control plane announces in a verified
`session_revoked` event is normally closed by that event first (see
[Event Types](#event-types)); the disappearance stays the teardown for every
other revocation. A live entry is redelivered on every
pull, so a consumer must tolerate re-observing the same `SessionID`.

| Field                | Type            | JSON Tag                            | Description                                                          |
|----------------------|-----------------|-------------------------------------|----------------------------------------------------------------------|
| `SessionID`          | `string`        | `"session_id"`                      | Session identifier                                                   |
| `JTI`                | `string`        | `"jti"`                             | Equals the session id; carried opaquely and **never** evaluated      |
| `Kind`               | `string`        | `"kind"`                            | One of the `SessionKind*` values; selects the member of `Target`     |
| `Target`             | `SessionTarget` | `"target"`                          | Exactly one member set, matching `Kind`                              |
| `ExpiresAt`          | `time.Time`     | `"expires_at"`                      | Absolute UTC deadline, **not** a relative timeout                    |
| `IdleTimeoutSeconds` | `int`           | `"idle_timeout_seconds,omitempty"`  | Idle window in seconds; `0` or absent means no idle window           |

**SessionTarget**

| Field     | Type                    | JSON Tag              | Description                        |
|-----------|-------------------------|-----------------------|------------------------------------|
| `SSH`     | `*SessionTargetSSH`     | `"ssh,omitempty"`     | Target of an `ssh` session         |
| `K8s`     | `*SessionTargetK8s`     | `"k8s,omitempty"`     | Target of a `k8s` session          |
| `TCP`     | `*SessionTargetTCP`     | `"tcp,omitempty"`     | Target of a `tcp` session          |
| `Desktop` | `*SessionTargetDesktop` | `"desktop,omitempty"` | Target of a `desktop` session      |

**SessionTargetSSH**

| Field             | Type       | JSON Tag                       | Description                                            |
|-------------------|------------|--------------------------------|--------------------------------------------------------|
| `User`            | `string`   | `"user"`                       | Local account the session logs in as                   |
| `AllowedCommands` | `[]string` | `"allowed_commands,omitempty"` | Closed set of command lines the session may run        |
| `SuperuserDenied` | `bool`     | `"superuser_denied,omitempty"` | The session may not run as an account with user id 0, whatever its name. The control plane sends the member only when it is `true` |

The session token carries the same target, signed. plexd reads the allowed
commands and whether the superuser is denied from the token it verified, never
from this copy.

**SessionTargetK8s**

| Field               | Type       | JSON Tag                         | Description                            |
|---------------------|------------|----------------------------------|----------------------------------------|
| `User`              | `string`   | `"user"`                         | Impersonated Kubernetes user           |
| `ImpersonateGroups` | `[]string` | `"impersonate_groups,omitempty"` | Groups impersonated alongside the user |

**SessionTargetTCP**

| Field  | Type     | JSON Tag | Description                                       |
|--------|----------|----------|---------------------------------------------------|
| `Host` | `string` | `"host"` | Host the node forwards the session's connections to |
| `Port` | `int`    | `"port"` | Port on that host                                 |

**SessionTargetDesktop**

| Field              | Type     | JSON Tag                        | Description                              |
|--------------------|----------|---------------------------------|------------------------------------------|
| `Mode`             | `string` | `"mode"`                        | One of the `DesktopMode*` values (see [Desktop Status](#desktop-status)) |
| `User`             | `string` | `"user,omitempty"`              | The operating system user the new desktop is started for; always present for `new_desktop`, never for `current_screen` |
| `ApprovalRequired` | `bool`   | `"approval_required,omitempty"` | The person at the node approves a `current_screen` session before the node streams its screen; a new desktop asks nobody. The control plane sends the member only when it is `true` |
| `DirectPathDisabled` | `bool` | `"direct_path_disabled,omitempty"` | Keeps the stream off the direct path: the node offers a host candidate on its mesh interface alone and accepts desktop traffic from the mesh alone, so the stream runs through a bridge's relay or not at all. The control plane sends it only when it is `true`, and only to a node that declared `FeatureDesktopRelay` |
| `SuperuserDenied` | `bool` | `"superuser_denied,omitempty"` | The new desktop may not run as an account with user id 0, whatever its name. The control plane sends it only when it is `true`, and never for `current_screen` |

The session token carries the same target, signed, and plexd reads the mode, the
user, the need for approval, whether the direct path is disabled and whether the
superuser is denied from the token it verified.

**SessionKind constants**

| Constant             | Value     | Description                                        |
|----------------------|-----------|----------------------------------------------------|
| `SessionKindSSH`     | `ssh`     | Mediates an SSH session; `Target.SSH` is set       |
| `SessionKindK8s`     | `k8s`     | Mediates a Kubernetes API session; `Target.K8s` is set |
| `SessionKindTCP`     | `tcp`     | Mediates a plain TCP forward; `Target.TCP` is set  |
| `SessionKindDesktop` | `desktop` | Serves a remote desktop; `Target.Desktop` is set   |

This agent provisions `tcp` entries, `ssh` entries on Linux and macOS, and
`desktop` entries on Linux on amd64 and arm64. `k8s` entries, `ssh` entries on
Windows, and `desktop` entries on every other target are decoded and settled as
unsupported.
See
[Secure Access Tunneling](../networking/secure-access-tunneling.md) for how plexd
consumes the block.

### `POST /v1/nodes/{node_id}/sessions/{session_id}`

A one-of session activity record: exactly one of `ssh`, `k8s`, `tcp`, or
`desktop` is set, selecting the session kind. plexd emits `tcp` rows for tcp
sessions, `ssh` rows for ssh sessions and `desktop` rows for desktop sessions;
the `k8s` variant is carried by the type and accepted by the server but not
emitted. Success is `204 No Content`.

**SessionActivityRequest**

| Field     | Type               | JSON Tag              | Description                     |
|-----------|--------------------|-----------------------|---------------------------------|
| `SSH`     | `*SSHActivity`     | `"ssh,omitempty"`     | SSH session lifecycle or command row |
| `K8s`     | `*K8sActivity`     | `"k8s,omitempty"`     | Per-request Kubernetes API row   |
| `TCP`     | `*TCPActivity`     | `"tcp,omitempty"`     | TCP session lifecycle or `session_active` row |
| `Desktop` | `*DesktopActivity` | `"desktop,omitempty"` | Desktop session lifecycle, `session_active`, stream or decline row |

**SSHActivity**

A row takes one of two shapes. A command row carries `command`, optionally with
`exit_code`, `started_at` and `completed_at`. A lifecycle row carries `phase`
plus `terminated_by` on `session_ended`, and no command fields. An ssh session
binds no listener, so plexd sends no `listener_endpoint`; the field stays for
the `session_started` rows older agents post with one, which the server still
admits. plexd never posts an empty `command`: the server refuses a row that
mixes the shapes.

| Field              | Type         | JSON Tag                         | Description                            |
|--------------------|--------------|----------------------------------|----------------------------------------|
| `Command`          | `string`     | `"command,omitempty"`            | Command line of an `exec` (1 to 1024 bytes); command rows only |
| `ExitCode`         | `*int`       | `"exit_code,omitempty"`          | Command exit code, on the row posted after the command exited |
| `StartedAt`        | `*time.Time` | `"started_at,omitempty"`         | RFC 3339 start time (UTC)              |
| `CompletedAt`      | `*time.Time` | `"completed_at,omitempty"`       | RFC 3339 completion time (UTC)         |
| `Phase`            | `string`     | `"phase,omitempty"`              | One of the `SSHPhase*` values; lifecycle rows only |
| `ListenerEndpoint` | `string`     | `"listener_endpoint,omitempty"`  | Never sent by plexd, because an ssh session binds no listener; kept for the `session_started` rows older agents post |
| `TerminatedBy`     | `string`     | `"terminated_by,omitempty"`      | One of the `TerminatedBy*` values; `session_ended` rows only |

**SSHPhase constants**

| Constant                 | Value             | Description                           |
|--------------------------|-------------------|---------------------------------------|
| `SSHPhaseSessionStarted` | `session_started` | An SSH session is ready to serve the connections the control plane asks for |
| `SSHPhaseSessionEnded`   | `session_ended`   | Close of an SSH session               |

**K8sActivity**

| Field          | Type    | JSON Tag                    | Description               |
|----------------|---------|-----------------------------|---------------------------|
| `Verb`         | `string`| `"verb"`                    | API verb                  |
| `ResourceKind` | `string`| `"resource_kind,omitempty"` | Target resource kind      |
| `Namespace`    | `string`| `"namespace,omitempty"`     | Target namespace          |
| `Name`         | `string`| `"name,omitempty"`          | Target object name        |
| `StatusCode`   | `int`   | `"status_code,omitempty"`   | Response status code      |
| `DurationMS`   | `int64` | `"duration_ms,omitempty"`   | Request duration in ms    |

**TCPActivity**

| Field          | Type    | JSON Tag                   | Description                                             |
|----------------|---------|----------------------------|---------------------------------------------------------|
| `Phase`        | `string`| `"phase"`                  | One of the `TCPPhase*` values; a `session_active` row carries the phase alone |
| `TargetHost`   | `string`| `"target_host,omitempty"`  | Forward target host                                     |
| `TargetPort`   | `int`   | `"target_port,omitempty"`  | Forward target port                                     |
| `ListenerEndpoint` | `string`| `"listener_endpoint,omitempty"` | Address the node's listener bound; set on `session_started` rows only |
| `BytesIn`      | `*int64`| `"bytes_in,omitempty"`     | Operator→target bytes (explicit `0` on `session_ended`) |
| `BytesOut`     | `*int64`| `"bytes_out,omitempty"`    | Target→operator bytes (explicit `0` on `session_ended`) |
| `TerminatedBy` | `string`| `"terminated_by,omitempty"`| One of the `TerminatedBy*` values                       |

**TCPPhase constants**

| Constant                 | Value             | Description                  |
|--------------------------|-------------------|------------------------------|
| `TCPPhaseSessionStarted` | `session_started` | Opening of a TCP session     |
| `TCPPhaseSessionActive`  | `session_active`  | The TCP session forwarded bytes since its previous `session_active` row |
| `TCPPhaseSessionEnded`   | `session_ended`   | Close of a TCP session       |

**DesktopActivity**, the control plane's `SessionActivityDesktop`

Every member but `Phase` belongs to one phase, and the control plane refuses it
on any other, so a caller leaves it empty there and `omitempty` drops it. A row
never carries the picture or the input. A desktop session binds no listener, so
the type has no `listener_endpoint`.

| Field           | Type     | JSON Tag                     | Description                                             |
|-----------------|----------|------------------------------|---------------------------------------------------------|
| `Phase`         | `string` | `"phase"`                    | One of the `DesktopPhase*` values                       |
| `Path`          | `string` | `"path,omitempty"`           | The path the stream runs over, `DesktopPathDirect` or `DesktopPathRelay`; required on `stream_started` |
| `RelayNodeID`   | `string` | `"relay_node_id,omitempty"`  | The `node_id` of the relay offer entry whose bridge carries the selected candidate pair of a relayed stream; required on `stream_started` with `DesktopPathRelay` and refused with `DesktopPathDirect`. The control plane refuses one that names no bridge node of the session's Domain with `400 invalid_session_activity`, and one that is no UUID with `400 malformed_session_activity_request` |
| `DeclineReason` | `string` | `"decline_reason,omitempty"` | One of the `DesktopDecline*` values; required on `session_declined` |
| `DeclineDetail` | `string` | `"decline_detail,omitempty"` | Free text for the operator on a `session_declined` row: at most `MaxDesktopDeclineDetailChars` characters of UTF-8 without control characters, newline and tab included |
| `TerminatedBy`  | `string` | `"terminated_by,omitempty"`  | One of the `TerminatedBy*` values; `session_ended` rows only |

**DesktopPhase constants**

| Constant                      | Value              | Description                  |
|-------------------------------|--------------------|------------------------------|
| `DesktopPhaseSessionStarted`  | `session_started`  | A desktop session is ready to serve the attaches the control plane asks for |
| `DesktopPhaseSessionActive`   | `session_active`   | Viewer input arrived since the session's previous `session_active` row; the row carries the phase alone |
| `DesktopPhaseStreamStarted`   | `stream_started`   | A stream came up over `Path`, one that took over an earlier stream included |
| `DesktopPhaseStreamEnded`     | `stream_ended`     | The session is left without a stream |
| `DesktopPhaseSessionDeclined` | `session_declined` | The node serves no stream for an attach; `DeclineReason` says why |
| `DesktopPhaseSessionEnded`    | `session_ended`    | Close of a desktop session   |

**DesktopPath constants**

| Constant            | Value    | Description |
|---------------------|----------|-------------|
| `DesktopPathDirect` | `direct` | A peer-to-peer WebRTC connection between the viewer and the node with nothing relaying it |
| `DesktopPathRelay`  | `relay`  | The stream runs through the relay of a bridge of the session's Domain; the row names the bridge in `RelayNodeID` |

**DesktopDecline constants**

The reasons of a `session_declined` row, and of the `declined` message the node
sends the viewer during the negotiation.

| Constant                                | Value                        | The node serves no stream because |
|-----------------------------------------|------------------------------|-----------------------------------|
| `DesktopDeclineTurnedOff`               | `turned_off`                 | its operator turned desktop sessions off in the agent's configuration |
| `DesktopDeclineTokenRefused`            | `token_refused`              | it refused the session token the viewer sent |
| `DesktopDeclineProtocolUnsupported`     | `protocol_unsupported`       | it does not speak the protocol version the viewer named |
| `DesktopDeclineApprovalRefused`         | `approval_refused`           | the person at the node refused the session |
| `DesktopDeclineApprovalTimedOut`        | `approval_timed_out`         | the person at the node did not answer in time |
| `DesktopDeclineScreenCaptureNotGranted` | `screen_capture_not_granted` | the operating system does not let the agent capture the screen |
| `DesktopDeclineInputControlNotGranted`  | `input_control_not_granted`  | the operating system does not let the agent inject input |
| `DesktopDeclineScreenUnavailable`       | `screen_unavailable`         | it has no screen to share |
| `DesktopDeclineUserUnknown`             | `user_unknown`               | the token of a `new_desktop` session names no `user`, or `/etc/passwd` does not list it |
| `DesktopDeclineNewDesktopUnavailable`   | `new_desktop_unavailable`    | it cannot start a new desktop for the target's `user`, with a detail that names what it lacks, or must not, because the token's target carries `superuser_denied` and the user has user id 0, or the token names a mode it does not serve |
| `DesktopDeclineNoPath`                  | `no_path`                    | neither a direct path nor a bridge of the Domain carried the stream; the detail is one of the `DesktopNoPath*` values |

`MaxDesktopDeclineDetailChars` (`256`) is the contract's limit on the detail of a
decline, counted in characters and not in bytes.

**DesktopNoPath constants**

The details of a `no_path` decline. The contract fixes the first two, which a
node sends before `ready`, in its place, when the target carries
`direct_path_disabled` and the node holds no entry of a relay offer; it leaves
the text of the third to the node.

| Constant | Value | Description |
|---|---|---|
| `DesktopNoPathNoBridgeRelays` | `no bridge relays` | The control plane answered the relay offer's fetch with `relays: []` |
| `DesktopNoPathOfferUnavailable` | `relay offer unavailable` | The fetch left the node without an offer: any answer but `200`, or a transport error. A node that declares no `desktop_relay` fetches nothing, and sends it for every attach whose token carries `direct_path_disabled` |
| `DesktopNoPathNoCandidatePair` | `no candidate pair connected` | No candidate pair connected: ICE failed after `ready`, or was still checking at the 30 s limit. plexd also sends it, before `ready`, when the target carries `direct_path_disabled` and it could not open its socket on the mesh address |

**TerminatedBy constants**

Shared by the `session_ended` rows of `ssh`, `tcp` and `desktop` sessions.

| Constant                     | Value            | Description                                   |
|------------------------------|------------------|-----------------------------------------------|
| `TerminatedByTTLExpired`     | `ttl_expired`    | Session reached its time-to-live              |
| `TerminatedByIdleTimeout`    | `idle_timeout`   | Idle window elapsed with no byte flow, or on a `desktop` session with no viewer input |
| `TerminatedByPlexdClose`     | `plexd_close`    | plexd closed the session locally              |
| `TerminatedByOperatorRevoke` | `operator_revoke`| Operator's access was revoked. Reported only for a close caused by a verified `session_revoked` event; a drained entry without the event is reported as `plexd_close`, because plexd cannot tell a revocation from a block the control plane failed to serve |

## Integrity

### `POST /v1/nodes/{node_id}/integrity-violations`

A batch of the tamper-evidence divergences the agent detected on the node: a
mismatched binary checksum, a tampered hook checksum, or a rotated SSH host key.
The endpoint takes a batch even for a single finding, so a lone violation travels
as a one-entry array rather than as a bare object. Success is `200 OK` with a
receipt, not `202`: the violation rows and the `integrity_alert` outbox event are
committed before the response is written.

The handler decodes with `DisallowUnknownFields` and caps the body at 32 KiB, so
an unknown or renamed field refuses the whole request.

**IntegrityViolationsRequest**

| Field        | Type                         | JSON Tag       | Description                                    |
|--------------|------------------------------|----------------|------------------------------------------------|
| `Violations` | `[]IntegrityViolationReport` | `"violations"` | 1 to `MaxIntegrityViolationsPerBatch` (128) entries |

An empty array is refused with `400 integrity_violations_empty` and an oversized
one with `integrity_violations_too_many`. `ReportIntegrityViolations` checks both
bounds locally and returns `ErrIntegrityViolationsEmpty` or
`ErrIntegrityViolationsTooMany` without sending, since a refused request would
take every violation in it down.

**IntegrityViolationReport**

| Field                 | Type                     | JSON Tag                          | Description                                     |
|-----------------------|--------------------------|-----------------------------------|-------------------------------------------------|
| `Kind`                | `IntegrityViolationKind` | `"kind"`                          | Artifact class the divergence applies to        |
| `DetectedBy`          | `IntegrityDetector`      | `"detected_by"`                   | On-node detector that surfaced it               |
| `ArtifactID`          | `string`                 | `"artifact_id"`                   | Affected artifact; non-empty after trimming, at most 4096 bytes |
| `ObservedChecksum`    | `string`                 | `"observed_checksum,omitempty"`   | Computed SHA-256, 32 raw bytes in standard-padded base64 |
| `ExpectedChecksum`    | `string`                 | `"expected_checksum,omitempty"`   | Baseline digest, same encoding                  |
| `ObservedFingerprint` | `string`                 | `"observed_fingerprint,omitempty"`| Observed host-key fingerprint, `SHA256:<base64>`|
| `ExpectedFingerprint` | `string`                 | `"expected_fingerprint,omitempty"`| Baseline fingerprint, same form                 |

`Kind` decides which digest pair is legal: a checksum kind carries the checksums
and no fingerprint, the host-key kind carries the fingerprints and no checksum.
Crossing them is refused with `400 integrity_violation_kind_mismatch`, which is
why the four digest fields are `omitempty` — an unset one must be absent from the
JSON rather than present and empty.

The checksum fields are declared `format: byte`, so the hex form the integrity
package works in decodes to 48 bytes and is refused with
`integrity_violation_checksum_invalid`. `integrity.WireChecksum` converts hex into
the wire form.

**IntegrityViolationKind constants**

| Constant                      | Value             | Description                       |
|-------------------------------|-------------------|-----------------------------------|
| `IntegrityKindBinaryChecksum` | `binary_checksum` | The agent's own binary            |
| `IntegrityKindHookChecksum`   | `hook_checksum`   | A hook script                     |
| `IntegrityKindSSHHostKey`     | `ssh_host_key`    | The mesh SSH host key             |

**IntegrityDetector constants**

| Constant                       | Value          | Description                                             |
|--------------------------------|----------------|---------------------------------------------------------|
| `IntegrityDetectorStartupScan` | `startup_scan` | The agent's sweep of the artifacts it holds baselines for. The enum has no value for a periodic re-scan, so the interval-driven sweeps report this one too |
| `IntegrityDetectorInotify`     | `inotify`      | The hooks-directory watcher reacting to a filesystem event |
| `IntegrityDetectorPreDispatch` | `pre_dispatch` | The check that runs immediately before a hook executes  |

A value outside either set is refused with `400
integrity_violation_kind_invalid` or `integrity_violation_detected_by_invalid`.

**IntegrityViolationsResponse**

| Field            | Type        | JSON Tag            | Description                            |
|------------------|-------------|---------------------|----------------------------------------|
| `AcceptedAt`     | `time.Time` | `"accepted_at"`     | Server-side commit timestamp           |
| `ViolationCount` | `int`       | `"violation_count"` | Rows persisted; matches the input length |

## SSE Events

### `GET /v1/nodes/{node_id}/events`

Returns `text/event-stream` with signed event envelopes.

**Envelope**

| Field       | Type              | JSON Tag       | Description                                   |
|-------------|-------------------|----------------|-----------------------------------------------|
| `ID`        | `string`          | `"id"`         | Unique event identifier (required)            |
| `Type`      | `string`          | `"type"`       | Event type discriminator (required)           |
| `Scope`     | `string`          | `"scope"`      | Scope the event applies to                    |
| `KeyID`     | `string`          | `"key_id"`     | Key id that selects the verifying signing key |
| `IssuedAt`  | `time.Time`       | `"issued_at"`  | Event timestamp                               |
| `Payload`   | `json.RawMessage` | `"payload"`    | Event-specific JSON payload                   |
| `Signature` | `string`          | `"signature"`  | Base64 Ed25519 signature over the SHA-512 digest of the canonical form |

`ParseEnvelope` requires `id` and `type`. See [Event Verification](event-verification.md)
for the canonical form and signature rules. The same type carries the key
change statements of `NodeStateSigningKey.KeyChanges` and the state pull's
signature envelope (see [Supporting types](#supporting-types)).

### Event Types

The event set is organized in two tiers. Contract types are emitted today,
except `session_connect`, which only a control plane with
[plexsphere/plexsphere#928](https://github.com/plexsphere/plexsphere/issues/928) emits; documented-coming types are named for
the platform's 14-type taxonomy.
Reconcile-driving payloads are opaque — the state pull is authoritative. `session_revoked` is the exception: its payload names the session to close before the reconcile. `session_connect` drives no reconcile at all: its payload names a connection to open.

| Constant                   | Value                   | Tier              |
|----------------------------|-------------------------|-------------------|
| `EventNodeStateUpdated`    | `node_state_updated`    | contract          |
| `EventPolicyUpdated`       | `policy_updated`        | contract          |
| `EventBridgeConfigUpdated` | `bridge_config_updated` | contract          |
| `EventActionRequest`       | `action_request`        | contract          |
| `EventSessionSetup`        | `session_setup`         | contract          |
| `EventPeerEndpointChanged` | `peer_endpoint_changed` | contract          |
| `EventNodeSecretsUpdated`  | `node_secrets_updated`  | contract          |
| `EventSessionRevoked`      | `session_revoked`       | contract          |
| `EventSessionConnect`      | `session_connect`       | contract          |
| `EventPeerRegistered`      | `peer_registered`       | documented-coming |
| `EventPeerPSKAssigned`     | `peer_psk_assigned`     | documented-coming |
| `EventPeerDeregistered`    | `peer_deregistered`     | documented-coming |
| `EventPeerKeyRotated`      | `peer_key_rotated`      | documented-coming |
| `EventRotateKeys`          | `rotate_keys`           | documented-coming |
| `EventSigningKeyRotated`   | `signing_key_rotated`   | documented-coming |

`action_request` is a contract type with an opaque payload: action dispatches are
delivered in the `executions` block of the state pull, so the event only triggers
a reconcile and the resulting pull carries the dispatch. `session_setup` is the
same shape for mediated access — the session is delivered in the `sessions` block
of that pull.

`session_revoked` is a contract type whose payload plexd decodes, as a
`SessionRevocation` naming the session the control plane revoked.
`tunnel.Dispatcher.SessionRevokedHandler` closes that session when it is live,
reports the `terminated_by` its `revoke_reason` maps to (see **RevokeReason
constants** under [Supporting types](#supporting-types)), and only then triggers
a reconcile, so the pull cannot drain the session first. A payload that does not
decode, or whose `session_id` is empty or differs from its `jti`, closes nothing:
the handler triggers the reconcile and returns the error. A session leaving the
`sessions` block stays the teardown for a revocation whose event never arrives.

`session_connect` is a contract type whose payload plexd decodes, as a
`SessionConnectRequest` (see [Supporting types](#supporting-types)) naming one
connection of an ssh or desktop session a client attached to.
`tunnel.Dispatcher.SessionConnectHandler` opens that connection with
`ControlPlane.OpenSessionConnection` when the session is live, and serves the
SSH login of an ssh session, or negotiates the stream of a desktop session, on
it. On a node whose operator turned desktop sessions off it opens the connection
of a desktop session too, to decline the attach with `turned_off`. It triggers
no reconcile, because the event carries no desired state. A payload that does
not decode, or whose `session_id` or `connection_id` is empty, opens nothing and
returns the error.

`node_secrets_updated` is a contract type whose payload carries the node's full
secret inventory. plexd treats the payload as opaque and only triggers a
reconcile, because the `secrets` block of the state pull is authoritative. The
pull is the only writer of the node API's secret index, so an event that arrives
late can never roll the index back.

`peer_endpoint_changed` is a contract type the control plane emits now, and plexd
treats it as a reconcile trigger. Its payload is never decoded: each peer's direct
endpoint rides the `peers` block of the state pull as `SnapshotPeer.Endpoint`, and
the event only brings the next pull forward. `peer_psk_assigned` is a reconcile
trigger too, and it never forces a fetch on its own: plexd fetches an edge PSK
from `GET /v1/nodes/{node_id}/peers/{peer_node_id}/psk` (see [Edge PSK](#edge-psk))
when a peer first appears, when its public key changes and after this node's own
key rotation, and a fetch still pending retries on the pull the event brings
forward.
