---
title: Desktop Relay
package: internal/bridge
---

# Desktop Relay

The desktop relay serves TURN (RFC 8656) on a bridge for the desktop streams of the mesh's Nodes (`internal/bridge`, `desktop_relay*.go`). A viewer whose browser reaches the target Node on no direct path allocates a relayed address at the bridge, with TURN over UDP or with TURN over TLS, and the bridge relays the stream between that allocation and the Node's mesh address inside the WireGuard mesh. DTLS runs end to end between the viewer and the Node, so the bridge carries ciphertext it cannot read. The bridge checks every request against a credential it derives from its own node secret key, so no state of a session reaches it. plexd implements the bridge's half of the sections "The relayed path" to "Desktop compatibility" of plexsphere's agent contract (`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere, read at `22ca4725e5`). The Node's half, the relay offer it fetches for each attach and the relayed path it gathers on, is in [Desktop Sessions](../desktop/desktop-sessions.md).

The relay runs on every bridge whose configuration does not opt out with `bridge.desktop_relay_enabled: false` (see [Configuration](#configuration)), on Linux, macOS and Windows alike (see [Limits](#limits) for how each is tested). It does not depend on public ingress: a bridge with `bridge.ingress_enabled: false` still serves it, over TLS included (see [With Ingress Opted Out](#with-ingress-opted-out)).

## Data Flow

![A viewer's browser reaches the bridge node over two transports: TURN over UDP to the UDP socket on :3478, bound to the wildcard address, and TURN over TLS to IngressManager, which holds the TLS claim on :443 and matches relayHost first, with the certificate ACMEManager obtains through TLS-ALPN-01 on :443. Each transport feeds a turn.Server of its own, which checks the credential, the quota and each permission with the relay key, derived by HKDF from the NSK. For each allocation the turn.Server gets a relayed socket on the bridge's mesh address through AllocatePacketConn, and the socket asks the Enforcer, through OpenPinhole, for a pinhole per allocation. The relayed socket exchanges UDP, mesh address to mesh address, through the WireGuard interface plexd0 with the target Node's mesh socket, which has a pinhole of its own, while DTLS and SRTP run end to end. The state pull, with bridge.desktop_relay and peers, reaches DesktopRelayReconcileHandler, which hands the peers and the TLS host to DesktopRelay.Apply.](../../diagrams/bridge-desktop-relay.svg)

1. The target Node of a `desktop` session fetches the relay offer for each attach with `GET /v1/nodes/{node_id}/sessions/{session_id}/desktop-relays`, but only when it declares the heartbeat feature `desktop_relay`: on Linux amd64 or arm64, with desktop sessions allowed and its WireGuard interface up. The offer names at most two bridges, each with a `turn:` URL per address of the bridge's public address on the reported UDP port, a `turns:` URL under the bridge's desktop relay host while the bridge reports that host `serving`, a username and a credential. The Node hands each entry to the viewer as an ICE server, binds a UDP socket on its own mesh address, and opens a pinhole from that socket to the mesh address of each offered bridge its last pull lists (see [Desktop Sessions](../desktop/desktop-sessions.md)).
2. The viewer sends a TURN Allocate to the bridge: over UDP to `bridge.desktop_relay_udp_port`, 3478 by default, on any address of the host, or inside one TLS connection to the desktop relay host on `bridge.desktop_relay_tls_port`, 443 by default. The ingress manager's listener of that port completes the handshake with the host's certificate and hands the connection to the relay (see [The Relay over TLS](#the-relay-over-tls)).
3. The `turn.Server` of the transport checks the realm, the username and its expiry, and the request's `MESSAGE-INTEGRITY` against the credential the bridge derives for the username (see [The Credential](#the-credential)), then the quota.
4. The relay's generator checks that the username's target is a peer of the last state pull, with a mesh address of the bridge's mesh address family. It binds a relayed socket on an ephemeral UDP port of the bridge's mesh address, bound to the mesh interface, and opens a pinhole from that socket to the target's mesh address through the Enforcer (see [Pinholes on the Bridge](#pinholes-on-the-bridge)).
5. The viewer's `CreatePermission` or `ChannelBind` names the target's mesh address, the only peer the relay admits. pion then writes the viewer's data from the relayed socket through `plexd0` to the Node's mesh socket, and the Node's datagrams back to the viewer, until the allocation ends (see [The End of an Allocation](#the-end-of-an-allocation)).

The reconcile loop drives the relay. On each pull that shows drift, the pull's `bridge.desktop_relay` block and its `peers` reach [`DesktopRelayReconcileHandler`](#desktoprelayreconcilehandler), which calls `DesktopRelay.Apply`. The peers are the targets the relay admits, each at its mesh address. The block names the host of the relay over TLS and the ACME account that orders its certificate.

## Configuration

Three keys of the `bridge` block govern the relay:

| Key | Field | Default | Description |
|-----|-------|---------|-------------|
| `desktop_relay_enabled` | `DesktopRelayEnabled` (`*bool`) | unset | The local switch for the desktop relay. Absent or `true`, the bridge serves the relay over UDP, and over TLS while its pull carries a `bridge.desktop_relay` block. `false` opts the host out: plexd opens no relay socket and claims no TLS host whatever the pull says, and reports `opted_out` with the [desktop relay status report](#desktop-relay-status-report). It alone governs the relay over both transports; `bridge.ingress_enabled` does not. An explicit `true` requires `bridge.enabled: true` |
| `desktop_relay_udp_port` | `DesktopRelayUDPPort` (`int`) | `3478` | The UDP port the relay serves TURN on, on every address of the host. 3478 is the port RFC 8656 assigns to TURN over UDP (`DefaultDesktopRelayUDPPort`). `0` means the default |
| `desktop_relay_tls_port` | `DesktopRelayTLSPort` (`int`) | `443` | The TCP port the relay serves TURN over TLS on, in the public ingress listener of that port. The default is the port of HTTPS rather than the 5349 of TURN over TLS, because a network that admits outbound TLS alone admits 443 (`DefaultDesktopRelayTLSPort`). `0` means the default |

`ApplyDefaults` turns a port of 0 into its default and leaves `DesktopRelayEnabled` nil. `DesktopRelayOptedOut()` is true exactly when `DesktopRelayEnabled` is non-nil and `false`, and every reader of the switch outside `config.go` goes through it. `Validate` checks the keys as follows:

| Field | Rule | Error Message |
|-------|------|---------------|
| `DesktopRelayEnabled` | An explicit `true` requires `Enabled=true` | `bridge: config: desktop_relay_enabled: true requires bridge mode to be enabled` |
| `DesktopRelayUDPPort` | 0 to 65535 when `Enabled` is true, whether the relay is on or opted out | `bridge: config: desktop_relay_udp_port: <port> is not 1 to 65535` |
| `DesktopRelayTLSPort` | 0 to 65535 when `Enabled` is true, whether the relay is on or opted out | `bridge: config: desktop_relay_tls_port: <port> is not 1 to 65535` |

The ports are checked while the relay is opted out too, so a wrong port surfaces before the switch is turned back on. An absent switch and an explicit `false` are valid without `bridge.enabled`, so a node outside bridge mode loads without the key.

```yaml
bridge:
  enabled: true
  access_interface: eth1
  access_subnets:
    - 10.0.0.0/24
  desktop_relay_udp_port: 3478 # the default
  desktop_relay_tls_port: 443  # the default
  # desktop_relay_enabled: false opts this host out of the desktop relay
```

plexd reads the configuration once per start, so a changed key takes effect, and is reported, with the next restart. Step 5e of `plexd up` logs `bridge subsystem initialized` with `desktop_relay=true` or `false`. A bridge that opts out logs `desktop relay: opted out by bridge.desktop_relay_enabled, no relay socket is opened` at Info.

A bridge host opts out in its local configuration, and plexd keeps no compatibility path. A bridge that upgrades without `bridge.desktop_relay_enabled` in its configuration therefore starts serving the relay: it binds the UDP port at start, and the TLS port once a pull carries a `bridge.desktop_relay` block. A host that must stay closed sets `bridge.desktop_relay_enabled: false` before it upgrades.

## Ports and the Host Firewall

The relay opens these sockets on a bridge:

| Port | Protocol | Address | Opened by | While |
|------|----------|---------|-----------|-------|
| `desktop_relay_udp_port`, 3478 | UDP | Every address of the host, the dual-stack wildcard | `DesktopRelay.Start`, or a later `RetryBind` | From start to shutdown |
| `desktop_relay_tls_port`, 443 | TCP | Every address of the host | The ingress manager, for the relay's claim, unless an ingress rule's listener already holds the port | A pull carries a `bridge.desktop_relay` block |
| 443, for a TLS port other than 443 | TCP | Every address of the host | The ingress manager, for the CA's TLS-ALPN-01 challenge, unless an ingress rule's listener already holds the port | A pull carries a block whose acme settings the bridge accepts |
| Ephemeral, one per allocation | UDP | The bridge's mesh address, bound to the mesh interface | The relay's generator | The allocation lives |

The [host firewall guard](../networking/host-firewall.md#the-input-port) holds no input port for the relay. A host firewall plexd does not manage must admit, by hand, UDP to `desktop_relay_udp_port` and TCP to `desktop_relay_tls_port`, and TCP 443 when the TLS port is another one. A NAT in front of the bridge forwards the same ports to it: the control plane builds a viewer's URLs from the public address the operator declared on the bridge Resource and the ports the bridge reports. To order the relay host's certificate, the bridge sends outbound HTTPS requests to the `directory_url` of the acme settings it orders with (see [The Claim](#the-claim)), which a firewall that filters outbound traffic must admit; the CA then connects to TCP 443 of the bridge for the challenge. The relayed sockets send and receive on the mesh interface alone, and plexd's mesh firewall admits their datagrams through a pinhole (see [Pinholes on the Bridge](#pinholes-on-the-bridge)).

The TLS port, 443 by default, lies below 1024, so its bind needs `CAP_NET_BIND_SERVICE`, as an ingress port does. The systemd unit `plexd install` writes grants it, and an older unit takes the drop-in [Ports Below 1024](public-ingress.md#ports-below-1024) shows. A refused bind logs `bridge: ingress: listen failed` with `hint="ports below 1024 need CAP_NET_BIND_SERVICE"`, and the report's `tls` member reads `bind_failed`. A TLS port of 1024 or above needs no capability, but the challenge port 443 still does, and a refused bind of 443 leaves the `tls` member at `certificate_not_ready` (see [The Claim](#the-claim)). The UDP port 3478 needs no capability.

plexd does not check that `desktop_relay_udp_port` differs from the bridge's other UDP ports, such as `wireguard.listen_port`, the NAT relay's pulled `listen_port` or the port of a `udp` ingress rule. Whichever socket binds second fails. When it is the relay's, the relay reports `bind_failed` and binds again before each periodic report (see [Reporter](#reporter)). The TLS port is shared with the ingress rules of the same TCP port: a ClientHello that names the relay host goes to the relay ahead of every rule with a `sni_host`, and a `tcp` rule without `sni_host` on that port holds it alone, so the relay over TLS reads `bind_failed` (see [The Claim](#the-claim)).

## The Credential

The control plane hands a viewer a username and a credential for each bridge it offers, and the bridge derives the same credential from its own node secret key (NSK) to check them, as the section "The relay credential" of the contract defines (`desktop_relay_auth.go`):

1. The relay key is HKDF-SHA256 with the bridge's 32-byte NSK as the input keying material, the 16 bytes of the bridge's node id as the salt and `plexsphere-desktop-relay-v1` as the info, 32 bytes long (`desktopRelayKey`).
2. The username is `1:<expiry>:<session id>:<target node id>`: the format version `1`, the session's expiry in Unix seconds, and the session id and the target Node's id as canonical lowercase UUIDs.
3. The credential is the standard padded base64 of the HMAC-SHA256 of the username under the relay key, 44 characters (`desktopRelayCredential`).
4. The realm is `plexsphere` (`desktopRelayRealm`).

`NewDesktopRelay` derives the relay key once and keeps it in memory. It reads no key itself: `plexd up` hands it the NSK it read at step 4b, which every node reads. It refuses an NSK that is not 32 bytes and a bridge node id that is no canonical lowercase UUID, and `plexd up` then fails with `plexd up: bridge: desktop relay: key: ...`.

pion calls the relay's `AuthHandler`, `authenticate`, for every `Allocate`, `Refresh`, `CreatePermission` and `ChannelBind`. It refuses a realm other than `plexsphere`, which pion never compares itself, and a username that does not parse or whose expiry has passed. For any other username it returns the username as the user id and the long-term key of RFC 8489, the MD5 of `username:plexsphere:credential` (`turn.GenerateAuthKey`), over the credential it derives for that username. pion checks the request's `MESSAGE-INTEGRITY` against that key and calls `onAuth` with its verdict, which logs a mismatch. pion answers each refusal with `401`. Because every `Refresh`, `CreatePermission` and `ChannelBind` passes the check, a username whose expiry has passed keeps nothing alive: its allocation ends at the lifetime it last asked for.

`parseDesktopRelayUsername` checks the version before the number of fields. The contract leaves room for a later version that adds a key id, a fifth field, so a username of another version is refused as a version this plexd cannot read, not as a malformed version 1. A username without a colon has no version field and is refused by its field count. The expiry is one or more decimal digits without a sign that fit an `int64`, and the username is refused from the instant of its expiry on. A canonical lowercase UUID is 36 characters of lowercase hex digits in groups of 8-4-4-4-12. Each refusal names its cause, and quotes a field to at most 64 characters:

| Username | Error |
|----------|-------|
| Empty | `bridge: desktop relay: username: is empty` |
| A first field other than `1`, in a username with a colon | `bridge: desktop relay: username: version "<field>" is not 1` |
| Not four fields | `bridge: desktop relay: username: has <n> fields, want 4` |
| An expiry that is no decimal number | `bridge: desktop relay: username: expiry "<field>" is no decimal number` |
| An expiry beyond `int64` | `bridge: desktop relay: username: expiry "<field>" is out of range` |
| An expiry at or before now | `bridge: desktop relay: username: expired at <RFC 3339 time in UTC>` |
| A session id that is no canonical lowercase UUID | `bridge: desktop relay: username: session id "<field>" is no canonical lowercase UUID: <problem>` |
| A target node id that is no canonical lowercase UUID | `bridge: desktop relay: username: target node id "<field>" is no canonical lowercase UUID: <problem>` |

The problem is `it is empty`, `it holds an uppercase hex digit`, `it holds '<c>', which is no hex digit`, `it has no hyphens`, `it has <n> characters, want 36` or `its hyphens are not those of 8-4-4-4-12 groups`.

No log line and no error names the NSK, the relay key or a credential. A Debug line may name a username, which a TURN request over UDP carries in the clear and which admits nothing without its credential.

The contract's example derives a credential from an NSK whose bytes count from `00` to `1f`. `TestDesktopRelayCredential_AgentContractVector` derives the same key, username and credential:

```text
NSK (hex):            000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
bridge node id:       0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1
session id:           0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2
target node id:       0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0
expires_at:           2026-12-19T14:13:20Z
relay key (hex):      1c8be29c8126e4c3cc907e962b23531bf007b460ae86b39454dc100281c8a2dc
username:             1:1797689600:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2:0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0
credential (base64):  iigpBjTtX3jwsoTyo7W9QzTq+WVX46JabqXrXZQ6voI=
```

## The TURN Server

`DesktopRelay` (`desktop_relay.go`) serves TURN with pion's `turn.Server` (`github.com/pion/turn/v5`). Each transport has a server of its own, built by `newServer`, with one generator and one permission handler per transport over the relay's shared state. pion fixes a server's sockets when it builds it, so a UDP socket bound by a later `RetryBind` needs a server of its own. pion's events name the protocol of every allocation UDP, so the client index that finds an allocation from its client's address is kept per transport. Both servers share:

| Setting | Value |
|---------|-------|
| `Realm` | `plexsphere` |
| `AuthHandler` | `authenticate` (see [The Credential](#the-credential)) |
| `QuotaHandler` | `quota`: 16 allocations per username, 512 in all |
| `EventHandler` | `OnAuth`, which logs a credential mismatch, and `OnAllocationCreated`, which records the allocation's client and logs it |
| `AllocationLifetime` | 10 minutes, pion's default, for an `Allocate` that asks for no lifetime |
| `StrictAddressFamily` | `true`: an `Allocate` without `REQUESTED-ADDRESS-FAMILY` asks for IPv4, as RFC 6156 says, whatever address the viewer reached the relay on |
| `LoggerFactory` | `desktopRelayPionLogs` (see [Logging](#logging)) |

### DesktopRelay

```go
type DesktopRelayPinholes interface {
    OpenPinhole(policy.Pinhole) (close func(), err error)
}

type DesktopRelayDeps struct {
    NodeID        string                     // the bridge's node id, a canonical lowercase UUID
    NSK           []byte                     // the bridge's 32-byte node secret key
    UDPPort       int                        // the port of TURN over UDP, 1 to 65535
    MeshIP        func() netip.Addr          // the bridge's current mesh address, invalid while it has none
    MeshInterface string                     // the mesh interface's OS name
    Pinholes      DesktopRelayPinholes       // nil opens no pinhole
    Status        *DesktopRelayStatusTracker // nil records nothing
    TLSPort       int                        // the port of TURN over TLS, 1 to 65535 when Ingress is set
    Ingress       *IngressManager            // the listener of TLSPort
    ACME          *ACMEManager               // the account of the relay host's certificate
}

func NewDesktopRelay(deps DesktopRelayDeps, logger *slog.Logger) (*DesktopRelay, error)
func (r *DesktopRelay) Start()
func (r *DesktopRelay) RetryBind()
func (r *DesktopRelay) Apply(block *api.DesktopRelayConfig, peers []api.SnapshotPeer) error
func (r *DesktopRelay) Close() error
```

`*policy.Enforcer` satisfies `DesktopRelayPinholes`. `plexd up` builds the relay in step 5e with the node's id, the NSK of step 4b, the two ports, `wgMgr.MeshIP`, the kernel's name of the mesh interface the policy is applied for, the Enforcer, the tracker, and the ingress and ACME managers.

- `NewDesktopRelay` derives the relay key and opens no socket. It refuses a UDP port outside 1 to 65535, with an ingress manager a TLS port outside 1 to 65535, a nil `MeshIP`, and what the key derivation refuses. It builds the [relay over TLS](#the-relay-over-tls) only when both `Ingress` and `ACME` are set.
- `Start` binds the UDP port on the dual-stack wildcard address and serves TURN on it, and the status reads `serving` on the port. It asks for 7 MiB (`relaySocketBuffer`) of receive and send buffer, and forces that size on Linux, as the [NAT relay](nat-relay.md#configure) does, and logs the sizes it reads back at Debug. A bind that fails, such as on a port another socket holds, logs one Error that names the port, reads `bind_failed`, and leaves plexd running. `Start` after `Close`, and a second `Start`, do nothing.
- `RetryBind` binds the UDP port again while its last bind failed, and does nothing otherwise or after `Close`. A retry that binds serves and logs Info; one that fails again logs only Debug. The [reporter](#reporter) calls it before each periodic report.
- `Apply` takes a state pull (see [DesktopRelayReconcileHandler](#desktoprelayreconcilehandler)).
- `Close` closes the server over UDP and its socket, ends the claim over TLS and the order of its certificate, closes the server over TLS and every connection it accepted, ends every remaining allocation with reason `relay_closed` and closes every pinhole the relay opened. It waits for the pinhole closes that run in the background, so it returns with every socket and pinhole closed. It sends no report and leaves the status as it is. `Apply` and `RetryBind` do nothing afterwards, and a second `Close` returns nil.

`Start`, `RetryBind`, `Apply` and `Close` run under one mutex, so a bind never runs beside a `Close` and nothing binds after it. The UDP server reads its socket through `desktopRelayServerConn`, which reads again after every error but a closed socket and logs each at Debug: pion's read loop ends for good on any read error, so the relay reads past them, as the NAT relay's dispatch loop does.

### Answers to a Viewer

| Request | Answer | When |
|---------|--------|------|
| Any request without `MESSAGE-INTEGRITY` | `401` | With the realm `plexsphere` and a nonce, the first step of the long-term credential mechanism |
| Any request | `401` | The realm is not `plexsphere`, the username does not parse or has expired, or `MESSAGE-INTEGRITY` does not match the credential |
| `Allocate` | `486` | The username holds 16 allocations, or the relay 512 (see [Quota](#quota)) |
| `Allocate` | `508` | The generator refuses it (see [The Generator](#the-generator)): among others a target that is no peer, a family other than the mesh address's, or a TCP allocation |
| `Allocate` | `440` | `REQUESTED-ADDRESS-FAMILY` holds a value that is neither IPv4 nor IPv6; pion answers it before the relay sees the request |
| `CreatePermission`, `ChannelBind` | `443` | A peer address of the other family than the allocation's, which is the mesh address's family. pion answers it before the relay's permission handler runs, so the relay logs no `desktop relay: permission refused` |
| `CreatePermission` | `403` | A peer address of the allocation's family other than the target's mesh address (see [Permissions](#permissions)) |
| `ChannelBind` | `401` | A peer address of the allocation's family other than the target's mesh address |

pion uses a lifetime the client asks for when it lies under an hour, and the 10 minutes of `AllocationLifetime` for a request without one or with an hour or more. A `Refresh` extends an allocation while its username holds.

### Quota

The relay counts the allocations itself, since pion counts none: those the generator reserved and those that live, per username and in all, over both transports. `quota`, the `QuotaHandler`, admits an `Allocate` while its username holds fewer than 16 (`desktopRelayMaxPerUsername`) and the relay fewer than 512 (`desktopRelayMaxAllocations`), and pion answers a refusal with `486`. A username names one desktop session, and a viewer opens one allocation per candidate gathering. Each allocation holds a socket on the mesh address. Each refusal logs `desktop relay: allocation refused` at Debug, with `reason=quota_per_username` or `quota_total`. The relay logs `desktop relay: allocation quota reached` at Warn once each time it fills up, and again only after its total fell below 512. The generator takes the place again under the relay's lock, because two TLS connections can pass the quota at once.

### The Generator

`desktopRelayGenerator` is the `turn.RelayAddressGenerator` of one transport. `AllocatePacketConn` allocates a relayed socket for the user id the credential check accepted, and checks in this order. Each refusal logs `desktop relay: allocation refused` at Debug with its reason, and pion answers it with `508`. Nothing is bound before the checks above `bind` passed, and a refusal after the reservation frees the place it took. The last three checks run after the bind and the opening of the pinhole: a refusal there ends the allocation with the reason its row names, which closes the socket and the pinhole and frees the place (see [The End of an Allocation](#the-end-of-an-allocation)).

| Reason | Error | Refused when |
|--------|-------|--------------|
| `username` | the parse error of [The Credential](#the-credential) | The user id no longer parses, such as for pion's probe of `EVEN-PORT`, which allocates without a username |
| `target` | `bridge: desktop relay: closed` | The relay is closed |
| `target` | `bridge: desktop relay: no state pull applied yet` | No `Apply` ran since the start |
| `target` | `bridge: desktop relay: the target is no peer of the last state pull` | The target node id is not among the last pull's peers |
| `target` | `bridge: desktop relay: the target has no valid mesh address` | The pull lists the target with a `mesh_ip` that does not parse |
| `target` | `bridge: desktop relay: allocation quota reached` | The quota is full at the reservation |
| `mesh_address` | `bridge: desktop relay: the bridge has no mesh address` | `MeshIP` returns an invalid address |
| `address_family` | `bridge: desktop relay: <network> requested, the mesh address <addr> is <udp4 or udp6>` | The requested family is not the mesh address's: an IPv6 `Allocate` on an IPv4 mesh, or an IPv4 one on an IPv6 mesh |
| `address_family` | `bridge: desktop relay: target <addr> is of another family than the mesh address <addr>` | The target's mesh address is of the other family |
| `bind` | the error of the bind | The relayed socket does not bind |
| `closed` | `bridge: desktop relay: closed` | `Close` stopped the relay while the socket was bound. The allocation ends with `relay_closed` |
| `target` | `bridge: desktop relay: the target moved while the allocation was made` | An `Apply` since the reservation lists the target at another mesh address. The allocation ends with `target_moved` |
| `target` | `bridge: desktop relay: the target left the peers while the allocation was made` | An `Apply` since the reservation no longer lists the target among the peers. The allocation ends with `target_left` |

`AllocateListener` refuses a TCP allocation (RFC 6062) with `bridge: desktop relay: tcp allocations are not served`, which pion answers with `508`, and logs `reason=tcp`. `AllocateConn` refuses the peer connection of one.

The relayed socket is UDP on an ephemeral port of the mesh address, bound to the mesh interface with `ifbind.Control`: `SO_BINDTODEVICE` on Linux and `IP_BOUND_IF` or `IPV6_BOUND_IF` on macOS, and no option on Windows, which receives on the strong host model. Each allocation reads the mesh address when it is made: one made after the bridge's mesh address moved sits on the new address, and one made before keeps its socket on the old one. Once bound, the generator opens the socket's [pinhole](#pinholes-on-the-bridge) and hands pion the socket as `desktopRelayConn`, whose `WriteTo` sends to the target's mesh address alone and refuses every other address with `bridge: desktop relay: write to <addr>, which is not the target`.

### Permissions

The permission handler of a transport finds the allocation of the request's client address through the transport's client index, which `OnAllocationCreated` fills, and admits a peer address only when it is the allocation's target and equals the mesh address the last pull lists for the target. A refusal logs `desktop relay: permission refused` at Debug with its reason:

| Reason | Refused when |
|--------|--------------|
| `unknown_client` | The client address holds no allocation on the transport |
| `ambiguous_client` | The client address holds more than one allocation on the transport |
| `not_target` | The peer address is not the target's mesh address, or no longer the one the last pull lists |

pion answers a refused `CreatePermission` with `403` and a refused `ChannelBind` with `401`, and a `Send` indication without a permission reaches no socket. A peer address of the other family than the allocation's never reaches the handler: pion answers it with `443` first and logs `peer address family mismatch`, which reaches the relay's log at Debug as a `desktop relay: pion:` line (see [Logging](#logging)).

### The End of an Allocation

An allocation ends once. Its relayed socket closes, the relay forgets it and frees its place in the quota, its pinhole closes, and the relay logs `desktop relay: allocation ended` at Debug with the reason:

| Reason | The allocation ended because |
|--------|------------------------------|
| `ended` | pion ended it: its lifetime passed without a `Refresh`, the client sent a `Refresh` with a lifetime of 0, or the client's TLS connection closed |
| `target_left` | An `Apply` no longer lists its target among the peers, also one that ran while the generator made the allocation (see [The Generator](#the-generator)) |
| `target_moved` | An `Apply` lists its target at another mesh address, also one that ran while the generator made the allocation |
| `claim_ended` | A pull without a usable `bridge.desktop_relay` block ended the claim over TLS; allocations over TLS only |
| `host_changed` | A pull named another relay host; allocations over TLS only |
| `relay_closed` | `Close` stopped the relay |

A target that left or moved ends the whole allocation, not its pinhole alone. pion keeps the permissions it granted, so an allocation kept alive would still send toward the old address, which may belong to another node by then. The viewer's ICE restart allocates again toward the address the pull lists. Closing the socket ends the allocation in pion too.

An allocation pion ends while the relay serves closes its pinhole on a goroutine of its own. pion closes the relayed socket with its allocation lock held, and a pinhole's close is a whole-chain apply of the mesh firewall: closed there, it would stall every datagram of every viewer on the transport. The socket closes and the quota frees at once, so the pinhole outlives its socket by the apply alone, and `Close` waits for these goroutines.

An end by `Apply`, the relay over TLS, `Close` or the generator closes the pinhole before it returns, but only after the rest of the end is done. For an allocation pion holds, closing the socket wakes pion's relay loop, which ends the allocation too, with its lock held: it finds the end done and returns at once, so pion goes on serving the other viewers while the apply runs. Such an end that finds the allocation ended by pion already waits until pion's end has closed the pinhole, so it too returns with the pinhole closed.

## The Relay over TLS

A viewer whose network blocks UDP and admits outbound TLS reaches the relay as TURN over TLS on a TCP port. A browser accepts a TURN server over TLS only under a host name whose certificate it trusts, so the bridge serves it under the desktop relay host, which the bridge's operator sets on the bridge Resource and the pull delivers in the `bridge.desktop_relay` block. `desktopRelayTLS` (`desktop_relay_tls.go`) claims that host on the ingress manager's listener of `desktop_relay_tls_port`, orders the host's certificate through the ACME account of the acme rules, and serves the connections the claim hands over with a `turn.Server` of its own. That server shares the credential check, the quota and the allocations' bookkeeping with the relay over UDP, so only the viewer's leg changes: the stream leaves the bridge as relayed UDP from its mesh address either way.

The relay builds the relay over TLS only with an ingress manager and an ACME account. `plexd up` builds both on every bridge whose relay is on, whatever `bridge.ingress_enabled` says. A relay without them serves no block: it logs `desktop relay: tls host not served, the bridge has no ingress manager or acme account` at Warn once while the pulls carry one, and reports no `tls` member.

### The Claim

`Apply` hands the pull's block to `desktopRelayTLS.apply`, which compares it with the claim it holds:

- **No block, or a host the claim refuses**: the claim refuses a host that is no exact DNS name of two labels or more, a wildcard among them, and a refused claim would fail every reconcile cycle, so the relay claims no such host and logs `desktop relay: tls host refused, the relay serves udp alone` at Warn once per host. Without a host to claim, a relay that holds a claim stops the order, ends the claim on the ingress listener, which closes its ports when no rule holds them and takes the host out of the ACME account, ends every allocation over TLS and closes every connection the claim accepted, with reason `claim_ended`, and logs `desktop relay: tls host released`. No order runs, and the relay over UDP serves on. A host of one label, such as `relay`, is a host the contract takes when its label holds 1 to 63 letters, digits and hyphens with no hyphen at either end, and the control plane may send one: for as long as the block carries it, the report's `tls` member names it in lowercase and reads `certificate_not_ready` with `acme_not_issued`. Without a block, and for any other refused host, such as a wildcard, an empty host or a label like `relay_1`, which the control plane never sends and would refuse in the member, the report carries no `tls` member.
- **The first block**: the relay builds the server over TLS, logs `desktop relay: tls host claimed` with the host and the port, sets the claim, reports, and starts the [order](#the-certificate-order) of the host's certificate at once, without waiting for a client. The server serves until `Close`, and every later claim's connections reach the same one.
- **The same host and acme settings again**: the relay sets the same claim, which keeps the order and the connections.
- **The same host with other acme settings**: the relay sets the changed claim and starts its order over.
- **Another host**: the relay stops the old order, ends every allocation over TLS and closes the old host's connections with reason `host_changed`, logs `desktop relay: tls host claimed` for the new host, sets the claim and starts the new host's order.

`IngressManager.SetDesktopRelayClaim` plans the claim with the block of the last ingress `Apply` (`planDesktopRelay` in `ingress_plan.go`):

- A `tcp` rule without `sni_host` on the claim's port routes every connection before the ClientHello is read, so the claim cannot share that port: the plan reads `bind_failed` and leaves the rules' tables alone.
- Otherwise the port's table, a new one when no rule holds the port, carries the relay host and the relay's `Accept`, so the port opens whatever the account can do, and a failed bind surfaces. The relay host belongs to the relay ahead of every rule of the port with a `sni_host`, exact and wildcard alike.
- The CA proves the host on port 443 (TLS-ALPN-01, see [The Challenge on Port 443](acme-sni.md#the-challenge-on-port-443)). For a claim on another port, the table of 443 carries the relay host as well, without the relay's `Accept`, for the challenge alone: the bridge answers the CA's challenge for the host ahead of every rule, and hands every other client of 443 to the rules. 443 opens for that when no rule holds it. A `tcp` rule without `sni_host` on 443 would take the CA's connection, which reads `acme_challenge_port_taken`.
- The certificate is ordered with the ingress block's `acme` member when the block has one, and with the claim's, the `bridge.desktop_relay` block's, otherwise. The control plane sends both alike when the pull carries both. The relay host joins the account as a driven host when the claim's own port bound and the acme settings and the rules of 443 let the CA prove it; otherwise it stays out of the account. A failed bind of 443 for a claim on another port does not keep it out.

A failed bind of a port the claim needs, its own port or, for a claim on another port, 443, is logged as every listen failure is, `bridge: ingress: listen failed`, and returned: `Apply` returns it, so the reconcile cycle fails, and the claim stays set. On a bridge that serves public ingress, the next cycle's ingress `Apply` binds again; on one that opts out, the relay's next `SetDesktopRelayClaim` with the same claim plans it again (see [With Ingress Opted Out](#with-ingress-opted-out)). Until then the two ports differ:

- A failed bind of the claim's own port makes the `tls` member read `bind_failed` and keeps the relay host out of the account, so no order runs.
- A failed bind of 443 for a claim on another port does neither. The `tls` member reads `certificate_not_ready` with `acme_not_issued`, the host joins the account, and the relay orders its certificate. The CA's challenge on 443 then reaches no listener of plexd, so an order that needs the CA fails and is retried as [The Certificate Order](#the-certificate-order) describes.

### The Certificate Order

`ACMEManager` takes the relay host as a driven host (see [ACMEManager](acme-sni.md#acmemanager)): the account does not order its certificate ahead of the first client, as it does for an acme rule's host, and no client's hello makes it order. The relay orders it through `ACMEManager.Obtain`, one attempt per call, from a goroutine of its own that runs from the claim on (`runOrder`):

1. It orders whenever `IngressManager.DesktopRelayTLS` reads `certificate_not_ready` with `acme_not_issued`: at once when the claim starts.
2. A failed order logs `desktop relay: certificate order failed` at Error with the host, the wait and the error, and is tried again after 30 s (`desktopRelayOrderFirstRetry`). Each further failure in a row doubles the wait, up to an hour (`desktopRelayOrderMaxRetry`): 30 s, 60 s, 120 s and so on.
3. An order that succeeds logs `desktop relay: certificate obtained` at Info, resets the count, and waits for the next change of the claim's state. When the host's certificate is lost again, such as when an account rebuilt by a changed ingress block starts with nothing issued, the order starts over at once. The rebuilt account answers from the certificate in the cache directory while it is valid, without a request to the CA.
4. While the account may not order, for its acme settings, a rule that takes its challenge port, or a failed bind of the claim's own port, the loop waits for a change. A failed bind of 443 alone does not stop it (see [The Claim](#the-claim)).
5. An order cut off because the account was replaced meanwhile is no failure: it logs `desktop relay: certificate order cut off, the account was replaced` at Debug, and the next attempt asks the new account.

`autocert` keeps the state of a failed order for a minute and answers every request for the host from it meanwhile. The first retry, after 30 s, is answered from that state without a request to the CA and logs its Error all the same; the second, 60 s later, reaches the CA again. A failed order is retried at the CA within 90 s that way, and the CA is asked at most once a minute.

Each attempt runs on a goroutine of its own, and the loop does not wait for it once the claim ends or changes: `autocert` bounds an order by five minutes of its own, which no caller can cancel. Ending the claim retires the host's account, which ends the attempt's requests, and `ACMEManager.Teardown` waits up to 10 s for an attempt in flight before it logs `bridge: acme: certificate requests still running after teardown` at Warn. The account's `autocert.Manager` renews the certificate it obtained, as it renews an acme rule's, and keeps it in `bridge.acme_cache_dir`, `<data_dir>/acme` by default (see [The Cache Directory](acme-sni.md#the-cache-directory)).

### Connections

The ingress manager routes each connection of the claim's port by the server name of its ClientHello (see [ClientHello Peeking](acme-sni.md#clienthello-peeking)). A server name equal to the relay host, in any case, goes to the relay:

1. On port 443, a hello with exactly the ALPN `acme-tls/1` for a host of the account is the CA's challenge, which the bridge answers and closes.
2. Before the account holds the host's certificate, the connection is closed with `no_certificate` before a handshake.
3. Otherwise `serveRelay` completes the handshake with the certificate the relay's order obtained, within the 10 s of `ingressHandshakeTimeout`, with TLS 1.2 or newer and no ALPN protocol: a TURN client offers `stun.turn` (RFC 7443) or nothing, and a server without protocols completes the handshake of either. It asks `autocert` with the hello of the order, whatever the client offers, so the certificate is the ECDSA P-256 one the order got, and a client cannot make the account order a certificate of another key type. A client that cannot use that key, or that fails the handshake otherwise, is closed with `tls_handshake_failed`.
4. The ingress manager hands the connection to the relay's `Accept`. From then on it is the relay's: neither the manager's routes nor its `Teardown` close it, and it leaves the connection count of the ingress status.

Both closes log `ingress connection closed` at Debug, as every closed ingress connection does. `accept` closes a connection whose server name is not the claimed host, which the claim of a host before may hand over late, and every connection after the claim ended or the relay closed, and logs `desktop relay: tls connection refused, its host is not claimed` at Debug. It feeds every other connection to the server over TLS.

A connection that holds no allocation 30 s (`desktopRelayTLSIdle`) after its handshake is closed, with `desktop relay: tls connection closed without an allocation` at Debug. The check runs again 30 s after the client's last allocation over TLS ended, and not in between: pion ends an allocation when its lifetime passes without a `Refresh`, or at a `Refresh` of 0, and leaves the client's connection open with a read goroutine of its own. Checked after the handshake alone, a client could hold any number of connections past the quota, which an ended allocation no longer counts against. A connection holds a socket of the bridge without an allocation for 30 s at most at a time.

## With Ingress Opted Out

`bridge.desktop_relay_enabled` alone governs the relay, so a bridge with `bridge.ingress_enabled: false` and the relay on still claims its relay host and opens the TLS port. `plexd up` builds the ACME manager and the ingress manager when the bridge serves public ingress or the relay, and builds neither when it opts out of both:

| `ingress_enabled` | `desktop_relay_enabled` | Managers | Public TCP ports | Line at start |
|-------------------|-------------------------|----------|------------------|---------------|
| absent or `true` | absent or `true` | Both, serving the rules and the claim | The rules' ports, the claim's port and 443 | none |
| `false` | absent or `true` | Both, serving the claim alone | The claim's port and 443, while a pull carries a block | `public ingress: opted out by bridge.ingress_enabled, no ingress rule is served, the desktop relay may open its TLS port` with `tls_port` |
| absent or `true` | `false` | Both, serving the rules alone | The rules' ports | `desktop relay: opted out by bridge.desktop_relay_enabled, no relay socket is opened` |
| `false` | `false` | Neither | None, whatever the pull says | `public ingress: opted out by bridge.ingress_enabled, no public listener is opened` and the relay's opt-out line |

A manager that serves the claim alone serves no ingress rule. `plexd up` hands it to no ingress handler and no ingress report, so the [ingress status](public-ingress.md#ingress-status-report) stays `opted_out`. `IngressManager.Setup` logs `ingress manager started for the desktop relay alone` at Debug, since the Info line of `plexd up` already names the TLS port, and `Teardown` logs `ingress manager stopped` at Debug. Its `Apply` would serve nothing and log `ingress: bridge.ingress_enabled is false, the block is not served` at Debug, and its `IngressStatus` and `RuleReports` return nil, as for a manager that is not active. The ACME account holds no host but the relay host.

No ingress `Apply` runs on such a bridge, so a failed bind of a port the claim needs is not retried by it. Instead each `SetDesktopRelayClaim` with the same claim plans the claim again while its last bind failed. The relay calls it on every `Apply`, and a failed bind fails the reconcile cycle, so the next cycle hands the relay the same pull again and binds again.

## Pinholes on the Bridge

plexd's mesh firewall ends in a default deny, and the control plane compiles no Policy rule for the relayed leg, so the relay opens the firewall for each allocation itself. The generator calls `Enforcer.OpenPinhole` (see [OpenPinhole](../networking/network-policy.md#openpinhole)) with:

```go
policy.Pinhole{
    Interface: meshIface, // the kernel's name of the mesh interface the policy is applied for
    Local:     local,     // the relayed socket's address and port, unmapped
    Remote:    target,    // the target's mesh address as the last pull lists it
}
```

The Enforcer adds two UDP allows ahead of the default deny on the mesh interface: in, from the target's mesh address to the relayed socket's address and port, and out, from the relayed socket's address and port to the target's mesh address. A pinhole names no remote port: TURN permissions are per address (RFC 8656 section 9), so the Node's port is unknown when the allocation is made. The local socket is plexd's own, so no other process can use the opening.

- A pinhole that does not open logs `desktop relay: pinhole not opened` at Warn with the session, the two addresses and the error, and the allocation goes on, so a relay whose Enforcer fails still serves a mesh that admits the traffic.
- With `policy.enabled: false`, without a firewall backend, or on a closed Enforcer, `OpenPinhole` makes no backend call and returns a close that does nothing: there is no default deny to open.
- Each opening and each close is one apply of the whole chain, which restarts the drop counts as every apply does, and logs `applied firewall rules` at Debug.
- A pinhole closes with its allocation (see [The End of an Allocation](#the-end-of-an-allocation)), and `Close` closes every pinhole the relay opened before `plexd up` tears the Enforcer down. A close whose apply fails is logged by the Enforcer, and its next apply removes the allows.

The target Node opens its own pinhole, from its mesh socket to each offered bridge's mesh address, for as long as the attach's stream needs it (see [Desktop Sessions](../desktop/desktop-sessions.md)).

## DesktopRelayReconcileHandler

```go
func DesktopRelayReconcileHandler(relay *DesktopRelay, logger *slog.Logger) reconcile.ReconcileHandler
```

The handler hands each desired state to the relay: its `bridge.desktop_relay` block, nil when the `bridge` block or the child is absent or `null`, and its `peers`. `relay` is nil on a bridge that opts out of the relay; the handler then touches nothing, whatever the pull carries. A nil snapshot changes nothing. An `Apply` that fails logs `desktop relay reconcile: apply failed` at Error and fails the cycle, so the reconciler keeps its snapshot and the next cycle applies the pull again (see [Reconciliation Cycle](../core/reconciliation.md#reconciliation-cycle)).

`DesktopRelay.Apply` records the peers, each node id in lowercase with its unmapped mesh address, as the targets the relay admits from then on. It ends every allocation whose target left the peers (`target_left`) or whose target's mesh address changed (`target_moved`), and hands the block to the [relay over TLS](#the-claim). An allocation the generator is making toward such a target is not among them yet: the generator checks the target again before it hands pion the socket, ends the allocation with the same reason and refuses the `Allocate` (see [The Generator](#the-generator)). The relay over UDP serves on whatever the block says. `Apply` after `Close` does nothing.

`plexd up` registers the handler on every bridge, right after the ingress handler. The reconciler calls its handlers in the order they were registered, in a pull's cycle and at the [restore](../core/reconciliation.md#restore-in-the-reconciler) of the stored state at start alike, so the ingress handler applies a cycle's rules before the relay sets its claim on the same listeners, and a port the rules freed is reported free in the same cycle. When the desired state passes its maximum age, the withdrawn state carries no `bridge.desktop_relay` block and no peers (see [Withdrawal](../core/reconciliation.md#withdrawal)): the claim ends, every allocation ends with `target_left`, and every new `Allocate` is refused until a pull lists peers again. The UDP socket keeps serving, and the report keeps reading `serving`.

## Desktop Relay Status Report

A bridge reports whether it serves the relay with `PUT /v1/nodes/{node_id}/desktop-relay-status`, so the control plane offers a viewer only a bridge whose relay answers. Only a node in bridge mode reports. No configuration key turns the report on or off: a bridge reports at its `heartbeat.interval`.

```json
{ "state": "serving", "udp_port": 3478, "tls": { "host": "relay.example.com", "port": 443, "state": "serving" } }
```

### Reported States

`state` and `udp_port` describe the relay over UDP alone, whatever becomes of the relay over TLS:

| State | Members sent | Set when |
|-------|--------------|----------|
| `serving` | `udp_port`, and `tls` while the relay holds a claim or the block names a host of one label | `Start` bound the UDP port, or a `RetryBind` bound it after a failed bind |
| `bind_failed` | `udp_port`, and `tls` while the relay holds a claim or the block names a host of one label | `Start` could not bind the UDP port. The state holds until a `RetryBind` binds it |
| `opted_out` | none | `plexd up` sets it once at start on a bridge with `bridge.desktop_relay_enabled: false`. Such a bridge opens no relay socket and claims no host, and sends no `tls`, which the control plane refuses on `opted_out` |

The `tls` member names the claimed host, the TLS port and the state `IngressManager.DesktopRelayTLS` reads, and a `reason` beside `certificate_not_ready` alone. For a host of one label, which the relay does not claim (see [The Claim](#the-claim)), it names that host in lowercase and the TLS port, and reads `certificate_not_ready` with `acme_not_issued`:

| `tls.state` | `tls.reason` | When |
|-------------|--------------|------|
| `bind_failed` | none | A `tcp` rule without `sni_host` holds the TLS port, or the TLS port did not bind |
| `certificate_not_ready` | `acme_directory_invalid` | No acme settings resolve, or their `directory_url` is no absolute https URL |
| `certificate_not_ready` | `acme_directory_not_allowed` | `bridge.acme_directory_urls` does not list the directory |
| `certificate_not_ready` | `acme_challenge_port_taken` | The TLS port is not 443, and a `tcp` rule without `sni_host` holds 443 |
| `certificate_not_ready` | `acme_not_issued` | The account holds no certificate for the host yet, or the block names a host of one label, which the relay does not claim and orders no certificate for |
| `serving` | none | The account holds the certificate the relay's order obtained for the host |

The relay sends no `tls` without a block, for a block whose host the claim refuses and that is no host of one label, such as a wildcard, and while the ingress manager holds no claim the relay set, such as one it refused while it was not active. It sets the member after each `apply`, and, while it holds a claim, whenever the ingress manager signals that what `DesktopRelayTLS` returns may have changed: at the end of every ingress `Apply`, of every `SetDesktopRelayClaim` that planned the claim, and of `Teardown`, and when the ACME manager reports a change of its issued hosts.

### Status Tracker

`DesktopRelayStatusTracker` (`desktop_relay_status.go`) sits between the relay and the reporter. It holds two halves that two writers set independently, the relay over UDP and the `tls` member, and signals each change. `plexd up` always creates one, also on a bridge that opts out.

```go
func NewDesktopRelayStatusTracker() *DesktopRelayStatusTracker
func (t *DesktopRelayStatusTracker) SetUDP(state string, port int)
func (t *DesktopRelayStatusTracker) SetTLS(tls *api.DesktopRelayStatusTLS)
func (t *DesktopRelayStatusTracker) SetOptedOut()
func (t *DesktopRelayStatusTracker) Request() api.DesktopRelayStatusRequest
func (t *DesktopRelayStatusTracker) Changed() <-chan struct{}
```

- `SetUDP` records `serving` or `bind_failed` on the UDP port and leaves the `tls` member as it is. `SetTLS` records a copy of the member, nil for none, and leaves the UDP half as it is. Each setter changes only its own half under the tracker's mutex, so a bind retry and a TLS state change never overwrite each other. `SetOptedOut` records `opted_out`.
- Each setter signals on `Changed` without blocking when the value differs from the held one. `Changed` has a capacity of 1, so several changes before the reporter wakes collapse into one signal, and the reporter then reads the latest state.
- `Request` builds the body: `opted_out` carries the state alone, whatever the other members hold, and `serving` and `bind_failed` carry `udp_port` and a copy of `tls` when it is set, with a `reason` only beside `certificate_not_ready`. Its `State` is empty while nothing was set.

### Reporter

`DesktopRelayStatusReporter` sends the report from a goroutine of its own, never from inside the reconcile handler, so a slow control plane never delays a reconcile cycle.

```go
type DesktopRelayStatusClient interface {
    ReportDesktopRelayStatus(ctx context.Context, nodeID string, req api.DesktopRelayStatusRequest) (*api.DesktopRelayStatusResponse, error)
}

func NewDesktopRelayStatusReporter(interval time.Duration, nodeID string, client DesktopRelayStatusClient, status *DesktopRelayStatusTracker, retryBind func(), logger *slog.Logger) *DesktopRelayStatusReporter
func (r *DesktopRelayStatusReporter) Run(ctx context.Context) error // always returns nil
func (r *DesktopRelayStatusReporter) SetInterval(d time.Duration)
```

`*api.ControlPlane` satisfies `DesktopRelayStatusClient`. A non-positive `interval` becomes 30 s, the default `heartbeat.interval`. `SetInterval` changes the interval while `Run` runs and ignores a value of 0 or less; `plexd up` re-paces the reporter that way with a delivered `heartbeat_interval` (see [Loops on the Heartbeat Interval](../core/heartbeat-service.md#loops-on-the-heartbeat-interval)). `Run` logs `desktop relay status: reporter started` and then sends one report:

1. at once, since `plexd up` sets the tracker before `Run`, from `Start` or `SetOptedOut`, so the state is known without a pull, and the contract asks for a report after each start;
2. when the tracker signals a change, after which the interval restarts, so an unchanged state goes out once per interval and never twice in quick succession after a change;
3. on every tick of the interval, an unchanged state included. Before that send the reporter calls `retryBind`, `DesktopRelay.RetryBind`, nil on a bridge that opts out, and only then spends a pending change signal, so a port freed meanwhile reads `serving` in that same report, and the change the retry signals sends nothing twice.

A send does nothing while the tracker holds no state. Nothing is sent at shutdown: the contract has no stopped state, and a report ages out after three heartbeat intervals. A failed send is not retried within its tick, and no answer changes the cadence: the next change or tick sends the state as it is then.

`plexd up` starts the reporter in step 17d on every bridge, with the heartbeat's interval, and does not wait for the WireGuard interface.

### Answers

No answer stops the loop, and none touches the relay:

| Answer | Reporter behavior |
|--------|-------------------|
| `200 OK` | Debug `desktop relay status: accepted`. After a not-served phase, one Info `desktop relay status: control plane accepts desktop relay status reports`. It ends a run of failures |
| `404` with any code but `desktop_relay_status_node_gone` | The control plane predates the report, as `api.IsDesktopRelayStatusNotServed` classifies it. Info `desktop relay status: control plane does not accept desktop relay status reports, retrying every interval` once per run of such answers. plexd keeps reporting every interval and keeps relaying |
| `404 desktop_relay_status_node_gone` | The node was removed while the request ran. Warn `desktop relay status: rejected, this node was removed` on every send |
| `api.ErrCredentialRefused`, `401` or `403` | Debug `desktop relay status: send failed`. The heartbeat names a refused node once, as it parks the agent |
| Any error after `ctx` ended | Nothing, because that is the shutdown |
| Anything else: `400 malformed_desktop_relay_status_request`, `400 invalid_desktop_relay_status`, `413 desktop_relay_status_body_too_large`, `500`, `501 desktop_relay_status_not_provisioned` or a transport error | Warn `desktop relay status: send failed` once for each run of failures, until a report is accepted again, and Debug after it |

A `501 desktop_relay_status_not_provisioned` is not a not-served answer: the deployment serves the route without wiring it. While a control plane rolls out, a replica of the previous release can answer `400 malformed_desktop_relay_status_request` to a report that carries `tls`; the bridge keeps its cadence, as the contract asks.

### What the Control Plane Does

The control plane keeps the latest report per node. A report is fresh for three heartbeat intervals of the node's Domain, 90 seconds under the default policy, which is why plexd sends an unchanged state again once per interval. The control plane offers a bridge in a relay offer only while its latest report is fresh and reads `serving` and the bridge has a public address, and it adds the bridge's `turns:` URL only while that report's `tls` names the host the operator set and reads `serving`. An operator reads what the control plane derives with `GetBridgeDesktopRelayStatus` on the bridge Resource: `not_reported`, `stale`, `opted_out`, `bind_failed`, `public_address_missing` or `relaying`, and for the relay over TLS `not_configured`, `not_reported`, `bind_failed`, `certificate_not_ready` or `serving`. A control plane that predates the report answers `404`, offers no relay, and plexd keeps its cadence. See "Desktop relay status" in plexsphere's agent contract for the rules and the timing.

## API Types

The wire types of the report and the pull's block are in `internal/api/types.go`. The relay offer a target Node fetches, `api.DesktopRelayOfferResponse`, is described with the Node's half in [Desktop Sessions](../desktop/desktop-sessions.md).

### DesktopRelayConfig

The `bridge.desktop_relay` block of the state pull (`api.BridgeSnapshot.DesktopRelay`), the control plane's `NodeStateBridgeDesktopRelay`. A control plane that predates the relay over TLS, and one whose bridge Resource has no desktop relay host, sends no child; an absent or `null` child decodes to nil and means no relay over TLS. The relay over UDP needs no child.

```go
type DesktopRelayConfig struct {
    Host string       `json:"host"`
    ACME *IngressACME `json:"acme,omitempty"`
}
```

| Field | Description |
|-------|-------------|
| `Host` | The host the bridge serves its relay over TLS under: an exact DNS host name of at most 253 characters, in lowercase and never a wildcard |
| `ACME` | The bridge's one ACME account, `IngressACME` (see [IngressACME](public-ingress.md#ingressacme)): the account the bridge's acme rules use, equal to the ingress block's `acme` member when both are present. Nil when no directory resolves, and the bridge then reports `certificate_not_ready` with `acme_directory_invalid` |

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

### DesktopRelayStatusRequest

The body of `PUT /v1/nodes/{node_id}/desktop-relay-status`, the control plane's `DesktopRelayStatusReport`. `ControlPlane.ReportDesktopRelayStatus` sends it as passed and validates nothing: the tracker builds only the shapes the contract admits.

```go
type DesktopRelayStatusRequest struct {
    State   string                 `json:"state"`
    UDPPort int                    `json:"udp_port,omitempty"`
    TLS     *DesktopRelayStatusTLS `json:"tls,omitempty"`
}
```

| Field | Description |
|-------|-------------|
| `State` | `serving` (`api.DesktopRelayServing`), `bind_failed` (`api.DesktopRelayBindFailed`) or `opted_out` (`api.DesktopRelayOptedOut`) |
| `UDPPort` | The relay's UDP port, 1 to 65535, on `serving` and `bind_failed`. An opted-out report leaves it 0, which `omitempty` drops |
| `TLS` | The report on the relay over TLS, sent with `serving` and `bind_failed` while the relay holds a claim or the block names a host of one label, and never on `opted_out` |

### DesktopRelayStatusTLS

The `tls` member, the control plane's `DesktopRelayStatusReportTLS`.

```go
type DesktopRelayStatusTLS struct {
    Host   string `json:"host"`
    Port   int    `json:"port"`
    State  string `json:"state"`
    Reason string `json:"reason,omitempty"`
}
```

| Field | Description |
|-------|-------------|
| `Host` | The host of the pull's block in lowercase: the claimed host, or a host of one label, which the relay does not claim |
| `Port` | The TCP port the relay over TLS answers on, or would answer on, `desktop_relay_tls_port` |
| `State` | `serving` (`api.DesktopRelayTLSServing`), `certificate_not_ready` (`api.DesktopRelayTLSCertificateNotReady`) or `bind_failed` (`api.DesktopRelayTLSBindFailed`) |
| `Reason` | Why the certificate is not ready, a token of the ingress status's `certificate_reason`; sent beside `certificate_not_ready` alone |

### DesktopRelayStatusResponse

```go
type DesktopRelayStatusResponse struct {
    AcceptedAt time.Time `json:"accepted_at"`
}
```

`AcceptedAt` is the instant the control plane received the report.

### DesktopRelayClaim

The relay's claim on the ingress manager's listener of one TCP port (`internal/bridge/ingress.go`):

```go
type DesktopRelayClaim struct {
    Host   string           // the relay host, an exact DNS name of two labels or more, compared without case
    Port   int              // the TLS port, 1 to 65535
    ACME   *api.IngressACME // the settings the certificate is ordered with when the ingress block has no acme member
    Accept func(net.Conn)   // receives each TLS connection to Host once its handshake completed
}

func (m *IngressManager) SetDesktopRelayClaim(c *DesktopRelayClaim) error
func (m *IngressManager) DesktopRelayTLS() (state, reason string)
func (m *IngressManager) DesktopRelayTLSChanged() <-chan struct{}
```

`SetDesktopRelayClaim` refuses a host that is no exact DNS name of two labels or more, as for an acme rule, or a wildcard, a port outside 1 to 65535, a claim without `Accept`, and a claim on a manager that is not active; the claim before stays then. nil ends the claim. A changed claim replaces the one before, whose host leaves the account, which starts a new one. An unchanged claim takes the call's `Accept` and returns the error of the last plan without planning again, except on a manager that serves no rules while its last bind failed (see [With Ingress Opted Out](#with-ingress-opted-out)). `DesktopRelayTLS` returns one of the `api.DesktopRelayTLS*` states and, with `certificate_not_ready`, the reason; both are empty without a claim. `DesktopRelayTLSChanged` is signalled, without blocking, when what `DesktopRelayTLS` returns may have changed.

## Security Properties

- The bridge holds no key of the stream. DTLS runs end to end between the viewer and the Node, so the relay carries ciphertext it cannot read, on both legs.
- No log line and no error names the NSK, the relay key or a credential. A username, which TURN sends in the clear, appears at Debug only.
- Every `Allocate`, `Refresh`, `CreatePermission` and `ChannelBind` passes the credential check, so after its session's expiry a credential refreshes nothing and gets no new permission. An allocation made before the expiry lives until the lifetime it last asked for, under an hour.
- A credential admits allocations toward one address, the mesh address the last pull lists for its target. The relayed socket sits on the bridge's mesh address and is bound to the mesh interface, its `WriteTo` sends to the target alone, the permission handler admits the target alone, and a target that leaves the pull or moves ends the allocation.
- Each pinhole opens one plexd socket toward one address, for UDP alone, for as long as its allocation lives. No fixed port and no standing exemption exist.
- The quota bounds what viewers can hold: 512 sockets on the mesh address in all, and 16 per session's username.
- Over TLS, no client's hello makes the account order a certificate: the relay orders the host's certificate on its own schedule, and the handshake uses the certificate that order obtained. A connection that holds no allocation is closed after 30 s.
- Not defended: the bridge learns nothing of a revocation. A credential admits allocations until its expiry; the target Node ends the stream of a revoked session itself. A holder of a bridge's NSK can derive a credential for any username at that bridge, and so allocate toward the mesh address of any peer of its pull until an expiry of its choosing. On a target Node whose policy is enforced, those datagrams pass only where the policy or the pinhole of an attach admits the bridge's mesh address. The NSK also authenticates the bridge to the control plane (see [Node Secret Key](../core/key-storage.md#node-secret-key-nsk)).

## Error Prefixes

| Source | Prefix |
|--------|--------|
| `Config.Validate` (switch) | `bridge: config: desktop_relay_enabled: true requires bridge mode to be enabled` |
| `Config.Validate` (ports) | `bridge: config: desktop_relay_udp_port: `, `bridge: config: desktop_relay_tls_port: ` |
| `NewDesktopRelay` (UDP port) | `bridge: desktop relay: udp port <port> is not 1 to 65535` |
| `NewDesktopRelay` (TLS port) | `bridge: desktop relay: tls port <port> is not 1 to 65535` |
| `NewDesktopRelay` (mesh address) | `bridge: desktop relay: no mesh address source` |
| `NewDesktopRelay` (key) | `bridge: desktop relay: key: ` |
| `plexd up` (step 5e) | `plexd up: `, followed by an error of `NewDesktopRelay` |
| Username parse | `bridge: desktop relay: username: ` |
| `newServer` | `bridge: desktop relay: <udp or tls> server: ` |
| `Start` and `RetryBind` | the error of `net.ListenUDP`, such as `listen udp :3478: bind: address already in use` |
| `AllocatePacketConn` | `bridge: desktop relay: ` (see [The Generator](#the-generator)) |
| Relayed socket bind | `bind to interface <iface>: ` (`ifbind.Control`), `bridge: desktop relay: <network> socket is a <type>` |
| `AllocateListener`, `AllocateConn` | `bridge: desktop relay: tcp allocations are not served` |
| `desktopRelayConn.WriteTo` | `bridge: desktop relay: write to ` |
| `Close` | `bridge: desktop relay: close: ` |
| `SetDesktopRelayClaim` (host) | `bridge: ingress: desktop relay host "<host>" is no exact DNS name of two labels or more` |
| `SetDesktopRelayClaim` (port) | `bridge: ingress: desktop relay port <port> is not 1 to 65535` |
| `SetDesktopRelayClaim` (Accept) | `bridge: ingress: desktop relay claim without Accept` |
| `SetDesktopRelayClaim` (inactive) | `bridge: ingress: manager is not active` |
| `SetDesktopRelayClaim` (bind) | `bridge: ingress: listen on :<port>: ` |
| `ACMEManager.Obtain` | `bridge: acme: no account is configured`, `bridge: acme: "<host>" is not a host of the account`, `bridge: acme: the account settings were replaced` |
| `ACMEManager.issuedCertificate` | `bridge: acme: no certificate of the driven host "<host>" is issued` |
| `Enforcer.OpenPinhole` | `policy: pinhole: ` |

## Logging

All relay log lines carry `component=bridge`, except the two lines of `plexd up` the table marks. pion's lines carry `scope` as well.

| Level | Message | Keys |
|-------|---------|------|
| `Info` | `desktop relay: serving over udp` | `udp_port`; logged by `Start`, and by a `RetryBind` that binds |
| `Info` | `desktop relay: allocation created` | `session_id`, `target_node_id`, `transport` (`udp` or `tls`), `relayed_address`; one line per allocation |
| `Info` | `desktop relay: tls host claimed` | `host`, `tls_port` |
| `Info` | `desktop relay: tls host released` | `host`, `reason` (`claim_ended`) |
| `Info` | `desktop relay: certificate obtained` | `host` |
| `Info` | `desktop relay status: reporter started` | `interval` |
| `Info` | `desktop relay status: control plane does not accept desktop relay status reports, retrying every interval` | `status`, `code`; logged once per run of such answers |
| `Info` | `desktop relay status: control plane accepts desktop relay status reports` | none; logged once after a not-served phase |
| `Info` | `desktop relay: opted out by bridge.desktop_relay_enabled, no relay socket is opened` | none; logged by step 5e of `plexd up` on a bridge that opts out |
| `Info` | `public ingress: opted out by bridge.ingress_enabled, no ingress rule is served, the desktop relay may open its TLS port` | `tls_port`; logged by step 5e of `plexd up` on a bridge that opts out of public ingress alone |
| `Info` | `public ingress: opted out by bridge.ingress_enabled, no public listener is opened` | none; logged by step 5e of `plexd up` on a bridge that opts out of public ingress and of the relay |
| `Info` | `bridge subsystem initialized` | `relay`, `ingress`, `user_access`, `site_to_site`, `desktop_relay`; logged by step 5e of `plexd up`, without `component` |
| `Info` | `ingress listener opened`, `ingress listener closed` | `listen_port`, `protocol`; for the claim's port and for 443, as for a rule's port |
| `Info` | `acme account configured` | `directory_url`, `contact`, `hosts`; logged whenever `Configure` builds an account, also for a relay host alone and when a changed relay host leaves the account |
| `Warn` | `desktop relay: tls host not served, the bridge has no ingress manager or acme account` | `host`; once while the pulls carry a block. `plexd up` builds both managers whenever the relay is on, so it does not log this |
| `Warn` | `desktop relay: tls host refused, the relay serves udp alone` | `host`, `error`; once per host |
| `Warn` | `desktop relay: pinhole not opened` | `session_id`, `remote`, `local`, `error` |
| `Warn` | `desktop relay: allocation quota reached` | `limit`; once each time the relay fills up |
| `Warn` | `desktop relay status: rejected, this node was removed` | `code`; logged on every send |
| `Warn` | `desktop relay status: send failed` | `error`; once for each run of failures |
| `Warn` | `bridge: acme: certificate requests still running after teardown` | none; also for an order of the relay host still in flight |
| `Error` | `desktop relay: udp bind failed` | `udp_port`, `error`; logged by `Start` |
| `Error` | `desktop relay: certificate order failed` | `host`, `retry_in`, `error` |
| `Error` | `desktop relay reconcile: apply failed` | `error` |
| `Error` | `bridge: ingress: listen failed` | `listen_port`, `protocol`, `error`, and `hint` for a permission error below port 1024; also for the claim's port and 443 |
| `Error` | `desktop relay teardown error` | `error`; logged by `plexd up` at shutdown, without `component` |
| `Debug` | `desktop relay: udp bind failed again` | `udp_port`, `error`; logged by `RetryBind` |
| `Debug` | `desktop relay: socket buffers set` | `receive_bytes`, `send_bytes`; or `error` when the sizes cannot be read back |
| `Debug` | `desktop relay: udp read failed` | `error`; a read of the UDP socket that failed for another reason than its close |
| `Debug` | `desktop relay: request refused` | `reason` (`realm`, `username` or `credential`), `method`, `client`, and `error` for `username` or `username` for `credential` |
| `Debug` | `desktop relay: allocation refused` | `reason`. For `tcp`: `transport`. For `username`, `target`, `mesh_address`, `address_family`, `bind` and `closed`: `session_id`, `target_node_id`, `transport`, `error`. For `quota_per_username` and `quota_total`: `session_id`, `target_node_id`, `limit` |
| `Debug` | `desktop relay: permission refused` | `reason` (`unknown_client`, `ambiguous_client` or `not_target`), `transport`, `peer`, and `session_id` and `target_node_id` when the client holds one allocation |
| `Debug` | `desktop relay: allocation ended` | `session_id`, `target_node_id`, `transport`, `relayed_address`, `reason` (see [The End of an Allocation](#the-end-of-an-allocation)) |
| `Debug` | `desktop relay: tls connections closed` | `host`, `connections`, `reason` (`claim_ended` or `host_changed`) |
| `Debug` | `desktop relay: tls connection refused, its host is not claimed` | `server_name`, `host`, `remote` |
| `Debug` | `desktop relay: tls connection closed without an allocation` | `host`, `remote`, `after` |
| `Debug` | `desktop relay: certificate order cut off, the account was replaced` | `host` |
| `Debug` | `desktop relay: pion: <message>` | `scope`, `severity` (`info`, `warn` or `error`) |
| `Debug` | `desktop relay status: accepted` | `state`, `accepted_at` |
| `Debug` | `desktop relay status: send failed` | `error`; for a refused credential, a `401` or a `403`, and after the first Warn of a run of failures |
| `Debug` | `ingress manager started for the desktop relay alone` | none; on a bridge that opts out of public ingress alone |
| `Debug` | `ingress manager stopped` | none; at Debug on a bridge that opts out of public ingress alone, at Info otherwise |
| `Debug` | `ingress: bridge.ingress_enabled is false, the block is not served` | `rules`; `plexd up` hands such a manager no block, so it does not log this |
| `Debug` | `ingress connection closed` | `listen_port`, `remote`, `server_name`, `reason`; `no_certificate` or `tls_handshake_failed` for a client of the relay host |
| `Debug` | `ingress acme challenge answered` | `server_name`, `remote`, `error`; also for the relay host |

pion's Trace and Debug lines, which it writes per packet, are dropped. Its Info, Warn and Error lines pass on at Debug as `desktop relay: pion: <message>`, because pion calls many a thing a warning that a viewer causes, and the relay logs what an operator needs itself. No line pion writes holds a credential or a key. The relay host's order logs neither `ingress certificate obtained` nor `bridge: acme: obtain certificate failed`, because `Obtain` logs nothing and the relay logs the outcome.

## Limits

| Limit | Value | Name |
|-------|-------|------|
| Allocations per username | 16 | `desktopRelayMaxPerUsername` |
| Allocations in all, over both transports | 512 | `desktopRelayMaxAllocations` |
| Lifetime of an allocation that asks for none, or for an hour or more | 10 min | `desktopRelayAllocationLifetime` |
| A TLS connection without an allocation, after its handshake and after its last allocation ended | 30 s | `desktopRelayTLSIdle` |
| The first wait after a failed certificate order, doubled per further failure | 30 s | `desktopRelayOrderFirstRetry` |
| The longest wait between two orders | 1 h | `desktopRelayOrderMaxRetry` |
| Receive and send buffer of the UDP socket | 7 MiB | `relaySocketBuffer` |
| The TLS handshake | 10 s | `ingressHandshakeTimeout` |

The bounds are constants with no configuration key.

- **One answering address per family.** The relay binds the wildcard address and so answers each viewer from the address the host's route lookup picks toward it, which need not be the address the viewer sent to. A bridge with one address per family, or behind a 1:1 NAT, answers from the address its offer names. On a bridge with a second address of one family, such as a secondary IPv4 address or an IPv6 temporary address preferred as a source, a viewer that uses the offer's URL of another address than the preferred source gets its answers from that source, and a browser drops them; pion's client does not check the source. Such a bridge serves browsers only on its preferred source address of each family. Answering from the address each datagram arrived on (`IP_PKTINFO`), or one socket per address, would lift the limit.
- **One family.** The relay relays over the family of the bridge's mesh address alone: an IPv4 mesh serves IPv4 allocations, and a viewer that asks for IPv6 gets `508`.
- **No TURN over plain TCP.** The relay serves TURN over UDP and over TLS, and opens no plain TCP listener. A viewer whose network blocks UDP reaches it over TLS alone.
- **No TCP allocations.** The relay serves no TCP allocation (RFC 6062). A viewer that reaches it over TLS still allocates a relayed UDP address.
- **No bandwidth cap.** The relay caps the number of allocations, per username and in all, and neither the rate nor the volume of an allocation's or a username's traffic.
- **ECDSA clients over TLS.** The handshake uses the ECDSA P-256 certificate the order obtained, so a client that cannot use an ECDSA P-256 key fails it with `tls_handshake_failed`.
- **One relay host per bridge.** A pull carries one `bridge.desktop_relay` block; a host of one label or a wildcard is refused.
- **No revocation.** The bridge learns nothing of a revoked session: an allocation lives until the lifetime it last asked for, and its credential admits new ones until the session's expiry.
- **A moved mesh address.** An allocation made before the bridge's mesh address changed keeps its socket on the old address.
- **No report at shutdown.** A stopped bridge stays in the relay offers until its last report ages out, three heartbeat intervals after it was sent.
- **An order runs on.** An order in flight when its claim ends is not cancelled. It runs until the retired account ends its requests, at most the five minutes of `autocert`, and its result is dropped.
- **macOS and Windows outside the e2e suites.** The e2e suites that run the relay, the [desktop suite](../development/desktop-e2e-test.md) and the [systemd suite](../development/systemd-e2e-test.md), run on Linux. On macOS and Windows the relay is tested by its unit tests, which CI runs on `macos-latest` and `windows-latest`, and its pinholes by the privileged traffic tests `TestPFController_RealTraffic` and `TestWFPController_RealTraffic` of the CI workflow.

## See Also

- [Desktop Sessions](../desktop/desktop-sessions.md): the Node's half, the relay offer and the relayed path of an attach
- [Public Ingress](public-ingress.md): the ingress manager whose listener holds the relay's claim
- [ACME and SNI Routing](acme-sni.md): the ACME account, the challenge on port 443 and ClientHello peeking
- [NAT Relay](nat-relay.md): the bridge's relay of WireGuard between peers behind NAT
- [Network Policy](../networking/network-policy.md#openpinhole): the Enforcer's pinholes
- [Host Firewall Guard](../networking/host-firewall.md): what plexd opens in a host firewall, which the relay's ports are not part of
- [Reconciliation](../core/reconciliation.md): the cycle that hands the relay each pull
- [Configuration Reference](../core/configuration.md#bridge): the `bridge` keys
- [Key Storage](../core/key-storage.md#node-secret-key-nsk): the node secret key the relay key derives from
