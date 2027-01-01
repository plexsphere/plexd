---
title: User Access Integration
package: internal/bridge
feature: PXD-0013
---

# User Access Integration

User access lets devices outside the mesh, such as an operator's laptop, reach the nodes of a bridge's Domain. Each way in is a user access provider of the `bridge.user_access` block of the bridge's state pull, which an operator authors on the bridge Resource in the control plane. A `wireguard` provider is a WireGuard interface on the bridge that admits the devices the operator registers by their public keys. A `tailscale` or `netbird` provider joins the bridge to that vendor's network with the vendor's client (see [VPN Providers](vpn-providers.md)). For every kind the bridge judges what arrives on the provider's interface for the mesh by the device rules the control plane compiled for the provider, forwards what a rule allows, and rewrites its source to the bridge's own mesh address (see [Policy and Device Traffic](#policy-and-device-traffic)).

A Linux bridge, a macOS bridge and a Windows bridge serve the providers (see [macOS](#macos) and [Windows](#windows) for what differs there). While `policy.enabled` is on, a `tailscale` or `netbird` provider that carries `rules`, an empty list included, is served on Linux alone; on macOS and Windows it is down with `policy_not_applied`. Every bridge reports whether it serves user access, and the state of each provider, with `PUT /v1/nodes/{node_id}/user-access-status` (see [User Access Status Report](#user-access-status-report)).

## Data Flow

![Devices of a wireguard provider reach the bridge node over WireGuard on the provider's UDP listen_port and arrive on the provider's WireGuard interface wg-ua-a0a0a0e1 with the address 10.99.0.1/24. The device rules and the source rewrite stand between that interface and the mesh WireGuard interface plexd0, which exchanges the traffic with the mesh peers in 10.42.0.0/16. The AccessController creates the provider's interface and configures its devices; a line joins it to the UserAccessManager, and a line joins the manager to the InterfaceKeyStore under <data_dir>/user-access. The control plane sends the bridge_config_updated event over SSE, which triggers a reconcile; the reconcile hands the desired bridge state to the UserAccessReconcileHandler, which calls Apply on the UserAccessManager. The manager's entries reach the UserAccessStatusReporter, which sends the status report to the control plane.](../../diagrams/bridge-user-access-data-flow.svg)

The control plane delivers the block in the state pull and announces a change with a `bridge_config_updated` event, which only triggers a pull (see [SSE Event Handling](#sse-event-handling)). `UserAccessReconcileHandler` hands the block to `UserAccessManager.Apply`, which serves each provider on its own. For a `wireguard` provider the manager reads the interface's private key from `InterfaceKeyStore`, has the `AccessController` create the interface, applies the provider's device rules to it, switches forwarding on between the interface and the mesh interface, adds the source rewrite with the `MeshSourceRewriter`, and then configures each device as a peer. `UserAccessPullHandler` runs on every successful pull, ahead of the reconcile handler: it brings the devices and the device rules of the providers the manager holds in line with the pull, hands over the pull's secret inventory, and retries the providers that are down (see [UserAccessPullHandler](#useraccesspullhandler)). `UserAccessStatusReporter` reads the manager and sends the report.

## Policy and Device Traffic

A device is no peer of the mesh. The bridge masquerades what a provider's interface forwards out through the mesh interface, so the packet leaves with the bridge's mesh address as its source, and a mesh node sees the device's traffic as the bridge's. A mesh node's WireGuard accepts from the bridge only the bridge's mesh address, so a packet that kept the device's address would be dropped by the first peer it meets.

The bridge is therefore the only node that can tell one device from another, and it judges a device's packet before it rewrites the source. The control plane compiles every Policy of the bridge's Project whose source is `*`, the provider or one of its devices into the `rules` of the provider. plexd judges by them two kinds of packets that arrive on the provider's interface: those that leave through the mesh interface, and those for the bridge's own mesh address. It judges nothing else that arrives there. On Windows more packets count as leaving through the mesh interface:

| A packet from a device to | Linux and macOS | Windows |
|---|---|---|
| a mesh node, or a network behind one | judged | judged |
| the bridge's own mesh address | judged | judged, and dropped even when a rule allows it (see [Windows](#windows)) |
| another device of the provider, or the bridge's address on the provider's interface | not judged | not judged |
| any other address of the bridge, such as the host's address in a vendor's network | not judged. On Linux it is judged like the mesh address when it lies in the mesh prefix and another interface than the provider's holds it | judged as one for the mesh, and it does not arrive, because the rewriter hands it to the mesh device |
| a network behind another interface of the bridge, such as another provider's pool, a site behind the bridge's own tunnel or its access LAN | not judged | judged as one for the mesh, and it does not arrive |

So no rule of plexd protects the bridge's address on the provider's interface. A service of the bridge that listens there, or on every address of the host, is open to the provider's devices, unless the host's own firewall keeps them out.

Every rule is an allow, and their order carries no meaning. The bridge drops a judged packet that no rule allows and sends the device no answer, so the device's connection times out. What a device sends in reply on a connection a mesh node or the bridge opened passes without a rule. For everything a device has to reach in the mesh, and on Linux and macOS for the services on the bridge's own mesh address, author a Policy whose source is `*`, the provider or the device itself. The control plane's guide shows [one that lets a single device reach one port](https://github.com/plexsphere/plexsphere/blob/27d679ef70d027731a76f3057214316f794bcbda/docs/how-to/mesh/give-a-device-access-to-the-mesh.md#allow-the-device-to-reach-the-nodes).

The `rules` member and the bridge's configuration decide together what the bridge does:

| `rules` | `policy.enabled` | What the bridge does with a judged packet |
|---|---|---|
| one or more rules | on | Forwards it when a rule allows it |
| `[]` | on | Drops it: no Policy allows the devices anything |
| absent or `null` | on | Forwards it unfiltered: the control plane predates device rules. The bridge logs `user access provider has no device rules, its traffic is forwarded unfiltered` at Info, once per provider while it lasts. What the users of a `tailscale` or `netbird` client send leaves a macOS or Windows bridge as the host's own traffic, so the bridge's own outbound policy still applies to it |
| any of these | `false` | Forwards it unfiltered: plexd applies no device rule. The bridge logs `user access: policy enforcement is off, device traffic is forwarded unfiltered` at Info when it starts |

Where the rules run, and what a changed set does to a connection that is open, depends on the platform:

| Platform | Where the rules run | An open connection when the set changes |
|---|---|---|
| Linux | The nftables table `inet plexd-devices`, with chains of its own per interface (see [Device rules](../networking/nftables-firewall.md#device-rules)) | Continues when a rule of the new set allows it, and ends at the device's next packet when none does |
| macOS | The pf anchor `com.apple/plexd`, with a block of lines per interface (see [Device rules](../networking/pf-wfp-firewall.md#device-rules)) | Continues in most cases. Where a rule went or changed, plexd ends every connection its devices opened to its destination, whatever the port, so one that another rule allows can end too. A restart of plexd ends every TCP connection the devices opened into the mesh or to the bridge's mesh address. A TCP connection that ended has to be opened again (see [Applying a device rule set](../networking/pf-wfp-firewall.md#applying-a-device-rule-set)) |
| Windows | The rewriter inside the plexd process that also translates the source (see [Device rules](../networking/wireguard.md#device-rules)) | Continues when a rule of the new set allows it, and ends at the device's next packet when none does |

On Linux a TCP connection can also lose an answer that comes late. Once a device has closed its sending side, a service on the bridge's mesh address, or a host behind another interface of the bridge, has 60 s to answer, and longer only while one side sends keepalives. A later answer can be dropped, whatever the rules allow (see [Stray TCP segments](../networking/nftables-firewall.md#stray-tcp-segments)).

A UDP flow with a service on the bridge's mesh address can go on after its rule went, when the service sends to the device by itself: the datagram then counts as a flow the bridge opened, and the device's answers pass. On macOS this holds for the service's next datagram (see [Applying a device rule set](../networking/pf-wfp-firewall.md#applying-a-device-rule-set)), and on Linux for one it sends after connection tracking has forgotten the flow. On Linux a rule for every protocol also allows other protocols, and the same holds for SCTP, GRE and ESP.

On Linux two more things can outlast a rule. A device without a rule can send an ICMP error about a flow of another device or of the bridge, because connection tracking counts an error as related to the flow it quotes, whoever sends it. And the user of a `tailscale` or `netbird` provider can go on with a revoked TCP connection to a service on the bridge's mesh address when the service sends on it while no rules stand, as during a restart of plexd. For a `wireguard` provider plexd ends such a connection when it puts the rules in force again (see [Stray TCP segments](../networking/nftables-firewall.md#stray-tcp-segments)).

A provider is up only while its current rules are in force. One rule plexd cannot translate refuses the whole set. Then, and when the firewall refuses the set, the provider goes down with `policy_not_applied`, and the bridge keeps serving the others. The `policy` block works the other way round: a node that cannot apply a new ruleset keeps the one it enforces.

The `policy` block of the pull is the bridge's own ruleset. It does not judge what arrives on a provider's interface for a mesh node, and its `drops` count nothing the device rules drop. It does filter what a mesh node sends to a device, where the packet arrives on the mesh interface. No device rule judges traffic from a site-to-site tunnel, and a Policy that opens a mesh node for a device opens it for the hosts behind the bridge's tunnels too (see [Routes and Policy](site-to-site-vpn.md#routes-and-policy)).

The destination node sees the bridge's mesh address and filters the packet under its own rules for that address. For a Policy whose source is a provider or a device, the control plane compiles that rule only while the bridge's heartbeat declares the feature `user_access_policy`. A bridge declares it while it serves user access with `policy.enabled` on (see [Request Payload](../core/heartbeat-service.md#request-payload)).

A rule with `log: true` makes the bridge write one Info line `device rule allowed connection` per connection the rule allows. The line names the provider, the rule and, for a rule for one device, the device (see [Connection logging](../networking/network-policy.md#connection-logging)).

## macOS

A macOS bridge serves every `wireguard` provider. It serves a `tailscale` or `netbird` provider only while that carries no `rules` or `policy.enabled` is `false`; otherwise the provider is down with `policy_not_applied`, and plexd disconnects its client (see [Device rules on macOS and Windows](vpn-providers.md#device-rules-on-macos-and-windows)).

A `wireguard` provider's interface is a utun device, which the kernel names `utunN`. The manager keeps the configured name, such as `wg-ua-a0a0a0e1`, for the WireGuard device, for the `interface` of `status.user-access` and for its log lines, and hands the `utunN` name the access controller reports to the device rules, to forwarding and to the source rewrite. The mesh interface they take is the kernel's name of `plexd0`, a `utunN` too. The Info line `utun device created` (`component=wireguard`) maps the two names with its keys `interface` and `utun`. A `tailscale` or `netbird` provider takes the interface its client reports; for Tailscale that is the interface that carries the client's address (see [VPN Providers](vpn-providers.md#tailscaleprovider)).

The source rewrite and the device rules live in pf, in the anchor `com.apple/plexd` that holds the policy chains and the bridge NAT (see [Mesh Source Rewrite](../networking/pf-wfp-firewall.md#mesh-source-rewrite) and [Device rules](../networking/pf-wfp-firewall.md#device-rules)). The lines of the device rules mark a device's packet where it arrives on the provider's interface. A packet no rule allows is dropped where it leaves through the mesh interface and where it is for the bridge's mesh address, and it passes toward any other destination. The rewrite's `nat` line carries `pass`, so pf skips the filter rules for a translated packet. Behind a provider with `rules` it translates only what a rule allowed. pf cannot judge an IP fragment by these lines, so it drops whatever a device sends into the mesh or to the bridge's mesh address in fragments. What a mesh node sends to a device is filtered by the bridge's policy chain when it arrives on the mesh interface.

macOS has one IPv4 forwarding knob for the whole host, `net.inet.ip.forwarding`. The manager claims one pair per provider with `EnableForwarding` and gives it back with `DisableForwarding` when the provider goes down: when it is removed or rebuilt, when its bring-up fails after its forwarding was switched on, when its changed device rules cannot be applied, and at `Teardown` (`UserAccessDeps.ReleaseForwarding`). The route controller restores the value it found once the last pair lets go, which is the bridge manager's, since `plexd up` stops that manager after the user access manager (see [Forwarding](route-controllers-macos-windows.md#forwarding)).

A listen port another socket holds reads `bind_failed`, as on Linux: wireguard-go binds the port as it brings the utun up, and the controller wraps the bind's `EADDRINUSE` with `ErrListenPortInUse`.

A macOS bridge that never set `bridge.user_access_enabled` serves what its pull enables from the upgrade on, and `false` opts it out (see [Activation](#activation)). Every macOS bridge writes its pf anchor once at start, through `CleanupUserAccess`, also with `policy.enabled: false` and `bridge.enable_nat: false`. The first provider that comes up takes a pf enable reference, so pf is switched on for a host that had it off, as a policy chain or the bridge NAT does.

## Windows

A Windows bridge serves every `wireguard` provider, and a `tailscale` or `netbird` provider under the same condition as a macOS bridge (see [macOS](#macos)).

While `policy.enabled` is on, no device of a `wireguard` provider reaches a service on the bridge's own mesh address, whatever its device rules allow. The bridge's own ruleset judges such a packet too, has no rule for a device's address, and drops it (see [The mesh address on a Windows bridge](../networking/wireguard.md#the-mesh-address-on-a-windows-bridge)). A device rule with `log: true` still writes `device rule allowed connection` for it, because plexd logs the connection before that ruleset drops the packet. The devices do reach the mesh nodes their rules allow, so run a service they need on another node.

A `wireguard` provider's interface is a Wintun adapter under its configured name, such as `wg-ua-a0a0a0e1`, which the device rules, forwarding, the source rewrite, the `interface` of `status.user-access` and the log lines all take, beside the mesh adapter `plexd0`. The adapter carries the first host address of `address_pool`, as on Linux, and Windows installs the on-link route for the pool, which the replies to its devices take. A `tailscale` or `netbird` provider takes the interface its client reports.

The source rewrite of a `wireguard` provider runs inside the plexd process (see [In-process mesh source rewrite](../networking/wireguard.md#in-process-mesh-source-rewrite)). `plexd up` builds a `wireguard.MeshRewriter` on a Windows bridge that does not opt out of both user access and site-to-site tunnels, sets it on the `WindowsController` of the mesh device before it creates that device, and hands it to `newAccessController`, which sets it on the provider's `WindowsController`. The tuns of both devices are then wrapped, and the rewriter is the `MeshSourceRewriter` the manager calls. What a device sends into the mesh is judged and translated before Windows sees it: the rewriter drops what no device rule allows, and what a rule allows leaves with the bridge's mesh address, so the destination node filters it under its rules for that address, as on Linux and macOS. The reply is translated back in the process too. The rewriter hands Windows what is addressed to the pool's prefix, which it reads from the adapter, or to a multicast or broadcast address, what a rule allows to the bridge's mesh address, the answers to what the bridge or a mesh node sent a device through the provider's interface, and what is no well-formed IPv4 packet. For a provider without `rules` it hands over everything addressed to the mesh address. Every other packet the rewriter does not drop goes to the mesh device, whose wireguard-go drops what no peer's allowed IPs cover, so a device reaches nothing else the Windows host routes. A packet or a first fragment whose TCP, UDP or ICMP header does not fit its bytes is dropped as `unsupported_protocol` rather than handed to Windows. A packet from a mesh node that answers no translated flow goes to Windows, whose forwarding and the bridge's policy on the mesh adapter decide it.

For a `tailscale` or `netbird` provider without `rules`, or with `policy.enabled: false`, plexd starts the vendor client as on Linux and adds no rewrite. The client's adapter is no device of the plexd process, so `AddMeshSourceRewrite` returns nil and logs at Info `mesh source rewrite not needed, the interface is no device of this process`. Tailscale documents that its Windows client ends a peer's TCP or UDP connection and opens a new one from the host ([Kernel vs. netstack subnet routing & exit nodes](https://tailscale.com/kb/1177/kernel-vs-userspace-routers)). NetBird documents that a routing peer rewrites the source to its own address on the destination network, and that only Linux can turn that off ([Masquerade](https://docs.netbird.io/manage/networks/masquerade), [How Routing Peers Work](https://docs.netbird.io/manage/networks/how-routing-peers-work)). Either way the traffic already carries the bridge's mesh address, and it leaves as the host's own traffic, so the bridge's own outbound policy applies to it as to every connection the node opens (see [What the rules govern](../networking/pf-wfp-firewall.md#what-the-rules-govern)). This rests on the vendors' documentation and is proven against the command stand-in only (see [VPN Providers](vpn-providers.md#testing)).

The manager switches forwarding on with `EnableForwarding` for every provider, as on Linux. For a `wireguard` provider the flag carries nothing, since the rewriter takes every packet of the provider's device that is not for the host. `forwardingKnobIsShared` is `false` on Windows, so the manager gives no pair back: a provider's adapter goes with the provider and the mesh adapter with the process, and a release after the adapter is gone would fail on its LUID. A vendor client's adapter keeps the flag plexd set, as `tailscale0` does on Linux.

A listen port another socket holds reads `bind_failed`, as on Linux and macOS. Windows reports the port as `WSAEADDRINUSE`, which Go does not equate with `EADDRINUSE`, so the controller asks `isAddrInUse` (`internal/bridge/addrinuse_windows.go`), which takes either, before it wraps the error with `ErrListenPortInUse`. A port inside one of Windows' reserved ranges fails with `WSAEACCES` and reads `setup_failed`. The host's firewall must let UDP to each provider's `listen_port` in, since plexd's WFP permits cannot open a port Windows Defender Firewall closes (see step 4 of the [Windows installation guide](../../how-to/windows-installation.md#_4-allow-inbound-wireguard-traffic)).

A Windows bridge that never set `bridge.user_access_enabled` serves what its pull enables from the upgrade on, and `false` opts it out (see [Activation](#activation)).

## The bridge.user_access Block

The block is the control plane's `NodeStateBridgeUserAccess`, each provider a `NodeStateBridgeUserAccessProvider`, each device a `NodeStateBridgeUserAccessDevice` and each device rule a `NodeStateBridgeUserAccessRule`. The section "User access" of [plexsphere's agent contract](https://github.com/plexsphere/plexsphere/blob/27d679ef70d027731a76f3057214316f794bcbda/docs/reference/api/plexd-agent-contract.md#user-access) defines it; the control plane delivers it since [plexsphere/plexsphere#1108](https://github.com/plexsphere/plexsphere/pull/1108), and the device rules since [plexsphere/plexsphere#1174](https://github.com/plexsphere/plexsphere/issues/1174). The pull lists the providers and the devices by `slug`. A bridge has a `wireguard` provider that admits two devices and a `tailscale` provider. One Policy allows `alice-laptop` HTTPS to one node, another allows every device of `field-team` ICMP to the mesh, and none covers `tailnet`. The bridge pulls:

```json
"bridge": {
  "user_access": {
    "enabled": true,
    "providers": [
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1",
        "slug": "field-team",
        "kind": "wireguard",
        "listen_port": 51821,
        "address_pool": "10.99.0.0/24",
        "max_devices": 64,
        "devices": [
          {
            "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1",
            "slug": "alice-laptop",
            "public_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "address": "10.99.0.2"
          },
          {
            "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d2",
            "slug": "bob-phone",
            "public_key": "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=",
            "address": "10.99.0.3"
          }
        ],
        "rules": [
          {
            "device_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1",
            "protocol": "tcp",
            "destination_cidr": "10.42.0.7/32",
            "ports": { "from": 443, "to": 443 },
            "log": true
          },
          {
            "protocol": "icmp",
            "destination_cidr": "10.42.0.0/16"
          }
        ]
      },
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2",
        "slug": "tailnet",
        "kind": "tailscale",
        "auth_secret_name": "tailscale-auth-key",
        "rules": []
      }
    ]
  }
}
```

Each provider carries `id`, `slug`, `kind` and `rules`, and the members of its kind. plexd reads the members of the provider's kind and ignores the others:

| Field | Type | Kinds | Description |
|---|---|---|---|
| `id` | string | every kind | The provider's id, a UUID. Its last 8 hex digits name the interface, and the id names the key file |
| `slug` | string | every kind | The provider's name within the bridge Resource; the log lines and the local status name it |
| `kind` | string | every kind | `wireguard`, `tailscale` or `netbird` |
| `listen_port` | int | `wireguard` | The UDP port of the provider's interface, 1 to 65535 |
| `address_pool` | string | `wireguard` | The IPv4 network, in CIDR notation, the interface and the devices take their addresses from |
| `max_devices` | int | `wireguard` | The most devices the provider admits. plexd decodes it and does not enforce it: the control plane refuses a device past the ceiling |
| `devices` | array | `wireguard` | The devices the provider admits; `[]` when it admits none |
| `auth_secret_name` | string | `tailscale`, `netbird` | The Secret that holds the key the provider joins with (see [VPN Providers](vpn-providers.md#the-join-key)) |
| `rules` | array | every kind | What the provider's devices may reach, one entry per device rule; `[]` when no Policy allows them anything. A control plane that predates device rules sends no such member (see [Policy and Device Traffic](#policy-and-device-traffic)) |

Each device carries:

| Field | Type | Description |
|---|---|---|
| `id` | string | The device's id; the Warn `user access device not served` names it |
| `slug` | string | The device's name within the provider |
| `public_key` | string | The device's WireGuard public key, 44 characters of standard base64 that decode to 32 bytes |
| `address` | string | The device's IPv4 address in the pool, its one allowed IP as a `/32` |

Each rule carries:

| Field | Type | Description |
|---|---|---|
| `device_id` | string | On a rule for one device: the `id` of that device in `devices`, compared without case. A rule for a device the provider does not serve matches no packet. A rule without the member covers every device of the provider |
| `protocol` | string | `tcp`, `udp`, `icmp` or `any` |
| `destination_cidr` | string | The prefix the devices may reach: a node's mesh address, the bridge's own included, the Domain mesh CIDR, or a network behind a node. On a `wireguard` provider an IPv6 prefix matches no packet, because its pool is IPv4 |
| `ports` | object | The destination ports `{from, to}`, 1 to 65535 with both ends included. Required for `tcp` and `udp`, refused for `icmp` and `any` |
| `log` | bool | `true` logs each connection the rule allows; absent means `false` |

The `enabled` member is the control plane's switch for the block: the bridge serves the providers only when it is `true` and the bridge's local configuration does not opt out (see [Activation](#activation)). The control plane sends `true` on every block it delivers, and a bridge without providers gets no block at all.

The block is whole. A provider missing from a later pull is torn down, a device missing from its provider is removed from the interface, and the `rules` of a pull replace the earlier ones. The bridge serves each provider on its own, so a provider it cannot serve leaves the others serving. A block whose `enabled` is `false` serves no provider. A `user_access` child that is absent or `null`, and a pull without a `bridge` block, serve none either, and they also delete every key file (see [The Key File](#the-key-file)). A block in the shape before plexsphere/plexsphere#1108, with `interface_name`, `listen_port` and `peers`, decodes to no providers, so a bridge under an older control plane serves nothing.

## Activation

A bridge serves the pulled providers when three conditions hold:

1. It runs in bridge mode: `mode: bridge` and `bridge.enabled: true`.
2. Its local configuration does not opt out: `bridge.user_access_enabled` is absent or `true`.
3. The block carries `enabled: true`.

The control plane sends `enabled: true` on every block, so the bridge host's configuration decides. A bridge that never set `bridge.user_access_enabled` starts serving the providers the control plane delivers after an upgrade. A host that must stay closed sets `bridge.user_access_enabled: false` before it upgrades.

| Field | Type | Default | Description |
|---|---|---|---|
| `UserAccessEnabled` | `*bool` | nil | `bridge.user_access_enabled`: the local switch for user access. nil and `true` serve, `false` opts out and is reported as `opted_out`. `UserAccessOptedOut()` is true exactly when it is non-nil and `false` |

`Validate` refuses only an explicit `true` while `bridge.enabled` is `false`, with `bridge: config: user access requires bridge mode to be enabled`. An absent key and an explicit `false` are valid without `bridge.enabled`, so a node outside bridge mode loads either. `Validate` does not read `mode`: `mode: node` with `bridge.enabled: true` and `bridge.user_access_enabled: true` loads, and serves no provider, because `plexd up` builds the bridge subsystem only when both conditions of step 1 hold.

A bridge with `bridge.user_access_enabled: false` opts out. Step 5e of `plexd up` builds no user access manager, so no code path creates a provider's interface or starts a vendor client, whatever the pull says. It runs `CleanupUserAccess` once instead, which on Linux removes every interface whose name starts with `wg-ua-` and the nftables table `plexd-mesh-nat` that an earlier process left behind, so no interface of that process keeps a port open, and on macOS writes the pf anchor without any rewrite line. A failed cleanup is logged at Error as `bridge: user access: clean up failed` and does not stop the start. After a cleanup that succeeded the step also removes the device rules an earlier process left, on Linux the nftables table `inet plexd-devices`; after a failed one they stay, because an interface of that process may still forward. A failed removal is logged at Error as `bridge: user access: remove device rules failed` and does not stop the start either. The step then logs `user access: opted out by bridge.user_access_enabled, no provider is served`, and `bridge subsystem initialized` reads `user_access=false`. The opt-out keeps the key files. The reconcile handler logs a Warn when the pull enables user access with providers (see [UserAccessReconcileHandler](#useraccessreconcilehandler)), and the bridge reports `opted_out`. plexd reads its configuration once per start, so a changed `bridge.user_access_enabled` takes effect, and is reported, with the next restart.

### The Replaced Keys

The six keys of the local model are replaced by what the control plane delivers. They stay parseable, so a configuration written for an older plexd still loads after an upgrade, and they are ignored: they have no default, no validation, and nothing reads them. In bridge mode, `plexd up` logs one Warn at start when any of them is set to a value other than its zero value:

```text
bridge: config: user access keys are ignored, the control plane delivers providers keys=[user_access_listen_port]
```

`Config.ReplacedUserAccessKeys()` returns the set keys in this order, and nil when none is set: `user_access_interface_name`, `user_access_listen_port`, `max_access_peers`, `user_access_provider_type`, `auth_key_env`, `setup_key_env`. See [bridge](../core/configuration.md#bridge) in the configuration reference.

## The Interface

A `wireguard` provider's interface is named `wg-ua-` and the last 8 hex digits of its id, lower case: `wg-ua-a0a0a0e1` for `0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1`. The name has 14 characters, inside the kernel's limit of 15. The first digits of a UUIDv7 are its timestamp and repeat for providers created within a minute, so the name takes the last ones. `UserAccessInterfacePrefix` holds the prefix `wg-ua-`, by which a start finds the interfaces a killed process left behind.

The interface listens on the provider's `listen_port` and takes the first host address of `address_pool` with the pool's prefix length: `10.99.0.1/24` for `10.99.0.0/24`. Each device becomes a peer of the interface with its `public_key` and its `address` as a `/32` allowed IP, without a preshared key.

## The Key File

The interface's private key is generated once and kept, so the provider's public key, which every device names as its peer's key, survives a restart. `InterfaceKeyStore` keeps it in `<data_dir>/user-access/<id>.key`, `/var/lib/plexd/user-access/<id>.key` on Linux, with the id in lower case. The file holds the standard base64 encoding of the 32 bytes, the form the node's own private key is stored in, and is written with mode 0600 through an atomic write. The store creates the directory with mode 0700 when it first needs it; a directory that exists keeps its mode. A file that does not decode to 32 bytes is an error and is never replaced, because a fresh key would invalidate every device: the provider reads `key_unavailable` until an operator fixes or deletes the file.

The key file lives as long as the pull lists the provider:

| Event | Key file |
|---|---|
| `plexd` restarts, or a killed process is restarted | kept; the provider comes back with the same public key |
| The bridge opts out with `bridge.user_access_enabled: false` | kept; no manager runs, so nothing deletes it |
| An applied block lists the provider, also one whose `enabled` is `false` | kept |
| An applied block no longer lists the provider | deleted |
| An applied block is absent or `null`, or the pull has no `bridge` block | every key file deleted |

`Apply` runs `Prune` with the ids of every provider the block lists, whatever `enabled` says, and `Prune` deletes the key file of every other id. It considers only regular files named `<id>.key`, so it leaves other files of the directory, such as the temp file of an interrupted write, alone. `Teardown` keeps every key file.

## Applying the Block

`Apply(ctx, block)` serves the block whole. It does nothing while the manager is not active.

1. It checks each listed provider (see [Checks](#checks)). A provider with an invalid or repeated id gets no state and no report entry.
2. A held provider whose entry is unchanged is kept. Unchanged means the same `kind` and the same verdict of the [checks](#checks), compared by its error text, and for a `wireguard` provider the same `listen_port` and `address_pool`, for a `tailscale` or `netbird` provider the same `auth_secret_name`; `slug`, `max_devices`, `devices`, `rules` and the case of the id change in place (see [Changed devices and rules](#changed-devices-and-rules)). The verdict depends on the providers before it in the block, so a provider whose own members stay the same is rebuilt when an earlier provider of the block comes to take its interface name or its vendor kind: it is torn down, an up one included, and reads `invalid_provider`.
3. A held provider the block no longer serves is torn down: its vendor client stopped or its interface removed, and its source rewrite removed. `user access provider removed` is logged. A block whose `enabled` is `false` serves no provider, so it tears down every held one. This comes after step 2, so that a device or a rule the block withdraws does not wait for the stop of another provider's client.
4. `Prune` deletes the key files of the providers the block does not list.
5. Any other provider is brought up, in block order. A held provider whose entry changed is torn down and brought up again; a `wireguard` provider keeps its key, because its id names the key file.
6. After every join has ended, one call of `DeviceRules.Keep` names the interfaces whose device rules stay and removes the rules of every other one (see [Which device rules stay](#which-device-rules-stay)).

On Linux and Windows the manager never switches forwarding off: the provider's interface is deleted with the provider, and the forwarding of the mesh interface belongs to the bridge manager. On macOS, where one knob serves the whole host, it gives back the forwarding pair of every provider it tears down (see [macOS](#macos)).

### Changed devices and rules

The devices of a kept `wireguard` provider that is up are brought in line with the block by public key, and its device rules with them. While the bridge applies device rules, `UserAccessPullHandler` does this on every pull, ahead of `Apply` (see [UserAccessPullHandler](#useraccesspullhandler)). The order is:

1. `RemovePeer` removes each device the block no longer lists. With `rules` it also removes each device whose address changed.
2. The device rules are applied for the devices of the new list.
3. `ConfigurePeer` configures each new device and each one with another address.

In this order no device can use the rules of another one that held its address before. With `rules`, the provider goes down with `policy_not_applied` when they cannot be applied, and when a device that could not be removed still holds an address the list gives to another device.

Changed `rules` of a kept `tailscale` or `netbird` provider are applied for the interface of its client without a new join. They are applied while the provider is down too, because its client may run all the same. When they cannot be applied, the provider goes down with `policy_not_applied`, and the manager closes the interface (see [Which device rules stay](#which-device-rules-stay)). On macOS and Windows, where the bridge cannot judge the client's traffic, a provider that gets `rules` is stopped and goes down with `policy_not_applied`.

### Checks

Every listed provider is checked first. The first check that fails puts the provider down with `invalid_provider`, and the provider's `user access provider down` line carries the error text:

| Check | Kinds | Error text |
|---|---|---|
| The id is a UUID in canonical form, in either case, other than the zero UUID (`api.ValidUserAccessProviderID`) | every kind | `the id is no UUID other than the zero UUID` |
| No earlier provider of the block has the same id, compared without case | every kind | `an earlier provider of the block has the same id` |
| `listen_port` is 1 to 65535 | `wireguard` | `listen_port <n> is outside 1 to 65535` |
| `address_pool` is an IPv4 prefix of length 30 or shorter | `wireguard` | `address_pool "<pool>" is no IPv4 prefix of length 30 or shorter` |
| No earlier `wireguard` provider of the block takes the same interface name | `wireguard` | `an earlier provider of the block takes the interface name <name>` |
| `auth_secret_name` matches the Secret name grammar `^[a-z][a-z0-9_-]{0,62}$` (`api.ValidSecretName`) | `tailscale`, `netbird` | `auth_secret_name "<name>" is no Secret name` |
| No earlier provider of the block has the same kind | `tailscale`, `netbird` | `an earlier provider of the block has the kind <kind>` |

A provider whose id fails one of the first two checks gets no state: the control plane refuses a whole report for one such entry, so it has no entry in the report, and its `user access provider down` line is logged once while the block lists it. A `wireguard` provider claims its interface name, and a vendor provider its kind, whatever its other checks say, so a later provider's verdict depends only on the providers before it. The `rules` are no part of these checks: a rule plexd cannot translate puts the provider down with `policy_not_applied` when the rules are applied.

### Bringing Up a wireguard Provider

The first step that fails sets the provider's reason:

1. The checks above: `invalid_provider`.
2. Without a `MeshSourceRewriter`, which only a build for a platform other than Linux, macOS and Windows lacks: `kind_not_served`.
3. `InterfaceKeyStore.LoadOrCreate(id)` reads or creates the key file: `key_unavailable`.
4. `AccessController.CreateInterface(name, key, listen_port, address)`: `bind_failed` when the error wraps `ErrListenPortInUse`, `setup_failed` for any other error. The manager removes an interface of that name afterwards.
5. With `rules`, and with `policy.enabled` on, `DeviceRules.Apply` puts the device rules in force on the interface: `policy_not_applied`. The manager removes the interface.
6. `RouteController.EnableForwarding(plexd0, name)`, then `MeshSourceRewriter.AddMeshSourceRewrite(name, plexd0)`: `setup_failed`. On macOS a failed rewrite gives the forwarding pair back. The manager removes the interface.
7. Each device becomes a peer, so none can send before the rules are in force. A device the bridge cannot serve is skipped, and the provider stays up.

Steps 5 and 6 use the name the operating system knows the interface by, a `utunN` on macOS.

The provider is then up, and `user access provider up` is logged. A device is skipped with the Warn `user access device not served` and one of these reasons, the first that applies:

| Reason | Cause |
|---|---|
| `invalid_public_key` | `public_key` is not 44 characters of standard base64 that decode to 32 bytes |
| `invalid_address` | `address` is no IPv4 address |
| `address_outside_pool` | `address` lies outside `address_pool` |
| `address_is_interface` | `address` is the interface's address |
| `duplicate_public_key` | An earlier device of the provider has the same key; the first one is served |
| `duplicate_address` | An earlier device of the provider has the same address; the first one is served |
| `configure_failed` | `ConfigurePeer` failed; the line carries `error`. The next `Apply` tries again, and on a bridge that applies device rules the next pull does |

Each skip is logged once while it lasts. A rule for a skipped device matches no packet.

### Bringing Up a tailscale or netbird Provider

The first step that fails sets the provider's reason (see [VPN Providers](vpn-providers.md) for the clients):

1. The checks above: `invalid_provider`.
2. Without a `MeshSourceRewriter`, as for a `wireguard` provider, or without a client of the kind: `kind_not_served`.
3. With `rules`, and with `policy.enabled` on, `DeviceRules.Apply` puts the device rules in force on the client's interface, so a client that already runs is judged before plexd starts it: `policy_not_applied`. The interface is the one the client reported last in this run of plexd, and before that the one it takes by default, `tailscale0` or `wt0`. When the client was another provider's before, these rules would let the users of that provider through, so the manager closes the interface instead (see [Which device rules stay](#which-device-rules-stay)), and starts no client while the firewall refuses that. On macOS and Windows every provider with `rules` ends here with `policy_not_applied`, and the manager disconnects its client (see [Device rules on macOS and Windows](vpn-providers.md#device-rules-on-macos-and-windows)).
4. A `tailscale` provider without a Domain mesh CIDR to advertise: `setup_failed`, before the inventory is read.
5. The secret inventory does not list `auth_secret_name`: `auth_secret_not_listed`.
6. The fetch of the Secret, in the version the inventory lists: `auth_secret_unreadable`.
7. `UserAccessClient.Start`: `client_missing` when the error wraps `exec.ErrNotFound`, `join_failed` for any other error.
8. The client reports no interface: the manager stops the client, `join_failed`.
9. The client reports another interface than the one of step 3, or step 3 closed the interface: the device rules are applied for the interface the client reports. When this fails the manager stops the client, `policy_not_applied`.
10. `EnableForwarding` and `AddMeshSourceRewrite` for the client's interface: the manager stops the client, `setup_failed`. On macOS a failed rewrite gives the forwarding pair back.

Steps 6 to 8 run outside the manager's mutex, so `Teardown` and the status readers do not wait for the Secret fetch or the client's start. Steps 9 and 10 run under the mutex, and a join that finds the manager torn down by then stops the client it started. A provider whose first join still runs has no report entry until the join ends.

## Retry

No reconcile cycle fails for a provider, so one broken provider never makes the reconciler apply the whole snapshot again. A provider that is down is tried again by `Retry`, which `UserAccessPullHandler` calls on every successful pull, drift or not. `Retry` brings up again every provider that is down for a reason it retries and whose next attempt is due on the manager's clock. The delay after a failed attempt is 5 s, doubling with each further failure to at most 60 s (5 s, 10 s, 20 s, 40 s, 60 s), or the `Retry-After` of a `429` answer to the Secret fetch (`APIError.RetryAfter`) when that is longer. The count is of consecutive failed attempts, whatever their reason, and starts again when the provider comes up or its entry changes. A provider is tried again at the first pull after its delay has passed.

| Reason | Retried |
|---|---|
| `invalid_provider`, `kind_not_served` | No, until the entry changes |
| `key_unavailable`, `bind_failed`, `setup_failed`, `policy_not_applied`, `auth_secret_not_listed`, `auth_secret_unreadable`, `join_failed`, `client_missing` | Yes |

A changed entry is brought up at once by `Apply`, whatever its reason was. A provider that is down with `policy_not_applied` and gets other `rules` is tried again within the same pull. The Domain mesh CIDR is read once at start, so a `tailscale` provider down for the missing CIDR stays down with `setup_failed` until a restart finds one. A `tailscale` or `netbird` provider with `rules` on macOS or Windows stays down with `policy_not_applied`, and every attempt disconnects its client again.

On a bridge that applies device rules, `Retry` leaves out a provider that `Apply` is going to remove or rebuild (see [UserAccessPullHandler](#useraccesspullhandler)).

A vendor client that runs keeps its join when the inventory lists a new version of its Secret or stops listing it: the inventory is read only at a join, and the next join uses the version it lists then.

## User Access Status Report

A bridge reports with [`PUT /v1/nodes/{node_id}/user-access-status`](../core/api-endpoints.md#user-access-status) whether its local configuration serves user access, so the control plane refuses a provider or a device that no bridge would serve, and how each provider fares. The report is the only way the public key of a `wireguard` provider's interface reaches the control plane: `plexctl bridge user-access device config` renders a device's configuration only while the provider's state carries the key. Every node in bridge mode reports, whether or not it opts out, and a node outside bridge mode sends nothing. The control plane's side of the report is plexsphere/plexsphere#1108.

### Reported States

| State | `bridge.user_access_enabled` | Meaning |
|---|---|---|
| `enabled` | absent or `true` | The bridge serves the providers the pull enables |
| `opted_out` | `false` | The bridge built no user access manager and serves no provider whatever the pull says |

The state follows from the local configuration alone, so one process always reports the same state. An `opted_out` report carries the state alone: its body is exactly `{"state":"opted_out"}`.

### Provider Entries

An `enabled` report carries `providers`: one entry per provider of the last applied block, in block order, built from `UserAccessManager.ProviderReports`. A provider whose id fails the id checks has no entry, and a vendor provider whose first join still runs has none until the join ends.

| Provider | Members |
|---|---|
| down | `id`, `health` `down`, `reason` |
| `wireguard`, up | `id`, `health` `up`, `public_key`, `connected_devices` |
| `tailscale` or `netbird`, up | `id`, `health` `up` |

`id` is the provider's id as pulled. `public_key` is the public half of the interface's key, 44 characters of standard base64. `connected_devices` counts the devices configured on the interface whose latest WireGuard handshake is at most 180 s old on the manager's clock; a device whose handshake is 181 s old, a peer the block does not list, and a peer that never completed a handshake do not count. The count is sent when it is 0 and is cut to 1,024, the contract's ceiling. The manager reads the handshakes of each up `wireguard` provider once per report; a failed read counts 0 and is logged at Debug. A vendor entry carries neither member: the vendor's network manages its own keys, and the control plane records no devices for such a provider. On a bridge that applies device rules, when a pull removes or rebuilds a provider that is up and its old or its new entry carries `rules`, the provider reads `down` with `policy_not_applied` until the `Apply` of the same cycle. plexd logs no `user access provider down` for that, unless it has to stop the provider (see [UserAccessPullHandler](#useraccesspullhandler)).

A report carries at most 256 entries (`api.MaxUserAccessStatusProviders`). A manager that reports more has the first 256 sent, in order, and the reporter logs the Warn `user access status: more providers than a report carries, reporting the first 256` with `providers` once on entering that state.

### Reasons

A reason is a token of the grammar `^[a-z][a-z0-9_]{0,62}$`, and the control plane stores any token of that grammar. plexd sends these:

| Token | Kinds | Meaning |
|---|---|---|
| `invalid_provider` | every kind | A member of the entry is malformed, or the entry clashes with an earlier one of the block (see [Checks](#checks)). Not retried until the entry changes |
| `kind_not_served` | every kind | This plexd serves no provider of the kind: the platform has no mesh source rewrite (a build for a platform other than Linux, macOS and Windows), the kind is unknown to it, or no client of the kind is built in. Not retried until the entry changes |
| `key_unavailable` | `wireguard` | The interface's key file could not be read, decoded or created |
| `bind_failed` | `wireguard` | The interface cannot listen on its `listen_port`, which another socket holds |
| `setup_failed` | `wireguard`, `tailscale`, `netbird` | The interface, its forwarding or its source rewrite could not be set up, or a `tailscale` provider has no Domain mesh CIDR to advertise |
| `policy_not_applied` | every kind | The bridge applies device rules, and the provider's current ones are not in force: plexd cannot translate one of them, the firewall refused the set, a device that could not be removed holds the address of another one, WireGuard did not come up on the bridge, or a `tailscale` or `netbird` provider carries `rules` on macOS or Windows. The `error` of the `user access provider down` line names the cause |
| `auth_secret_not_listed` | `tailscale`, `netbird` | The secret inventory does not list `auth_secret_name`, a Secret the bridge may not read |
| `auth_secret_unreadable` | `tailscale`, `netbird` | The inventory lists the Secret, but the bridge could not fetch or open it |
| `join_failed` | `tailscale`, `netbird` | The client did not join the network with the key, or reports no interface after it did |
| `client_missing` | `tailscale`, `netbird` | The host has no client of the kind: its executable is not found |

The contract's table lists every one of them. The `UserAccessReason*` constants of `user_access.go` hold the tokens.

### Reporter

`UserAccessStatusReporter` (`user_access_status.go`) sends the report from a goroutine of its own. It follows the loop of the [ingress status reporter](public-ingress.md#reporter) as a type of its own.

```go
type UserAccessProviderReport struct {
    ProviderID       string
    Kind             string // the kind as pulled
    Health           string // api.UserAccessHealth*
    Reason           string // a UserAccessReason* while Health is down
    PublicKey        string // a wireguard provider's public key while it is up
    ConnectedDevices int    // a wireguard provider's connected devices while it is up
}

// UserAccessProviderReportSource is the part of *UserAccessManager the reporter reads.
type UserAccessProviderReportSource interface {
    ProviderReports() []UserAccessProviderReport
    ReportChanged() <-chan struct{}
}

func NewUserAccessStatusReporter(interval time.Duration, nodeID string, client UserAccessStatusClient,
    optedOut bool, providers UserAccessProviderReportSource, logger *slog.Logger) *UserAccessStatusReporter
func (r *UserAccessStatusReporter) Run(ctx context.Context) error // returns nil when ctx is done
func (r *UserAccessStatusReporter) SetInterval(d time.Duration)
```

`*api.ControlPlane` satisfies `UserAccessStatusClient`. The state is fixed at construction: `opted_out` when `optedOut` is true, `enabled` otherwise. `providers` is nil on an opted-out bridge. A non-positive `interval` becomes 30 s. `SetInterval` changes the interval while `Run` runs and ignores a value of 0 or less: `Run` takes it at its next select and restarts the interval, and a value set before `Run` applies from the first tick and is the `interval` of the started line. The 5 s gap of on-change sends stays. `plexd up` re-paces the reporter that way with a delivered `heartbeat_interval` (see [Loops on the Heartbeat Interval](../core/heartbeat-service.md#loops-on-the-heartbeat-interval)). The reporter's logger carries `component=bridge`.

`Run` logs `user access status: reporter started` with `interval` and `state`, sends one report at once, and then:

- **On a change.** When `ReportChanged` signals, it builds the report and does nothing when its entries equal those of the last accepted report in `id`, `health`, `reason` and `public_key`. Otherwise it sends when at least 5 s have passed since the last on-change send, and arms one timer for the rest of the 5 s when they have not. When the timer fires, it builds the report again and sends it only when its entries still differ from those of the last accepted report, so a change undone within the 5 s sends nothing. An on-change send restarts the interval.
- **On a tick.** It drops a pending change signal and the timer, and sends.
- **When `ctx` is done.** It returns nil and sends nothing.

A change of `connected_devices` alone sends nothing; the tick carries it. The manager signals `ReportChanged` without blocking at the end of every `Apply`, every `TakeRules` on a bridge that applies device rules, every `Retry`, and so every `SyncSecretInventory`, and `Teardown`. The send at start carries no entries, because no pull is applied yet; the first `Apply` signals, and the entries follow. A failed send is not retried within its tick, and the report never gates serving: the reporter only reads the manager.

Step 17d of `plexd up` starts `bridge.NewUserAccessStatusReporter(statusInterval, identity.NodeID, client, cfg.Bridge.UserAccessOptedOut(), userAccessProviders, logger)` beside the relay and the ingress status reporters, whenever bridge mode runs. `statusInterval` is `heartbeat.interval`, 30 s by default. `userAccessProviders` is the manager, or an untyped nil on a bridge that opts out.

### Answers

No answer stops the loop, and none changes what the bridge serves:

| Answer | Reporter behavior |
|---|---|
| `200 OK` | Debug `user access status: accepted` with `state`, `providers` (the number of entries sent) and `accepted_at` on every accepted send. Info `user access status: reported` with `state` and `providers` for the first accepted send. After a not-served phase, one Info `user access status: control plane accepts user access status reports` |
| `404` with any code but `user_access_status_node_gone`, or `501 user_access_status_not_provisioned` | The control plane does not serve the report, as `api.IsUserAccessStatusNotServed` classifies it. Info `user access status: control plane does not accept user access status reports, retrying every interval` with `status` and `code`, once on entering that state. plexd keeps reporting every interval and keeps serving as the pull says |
| `404 user_access_status_node_gone` | The node was removed while the request ran. Warn `user access status: rejected, this node was removed` with `code` on every send |
| `api.ErrCredentialRefused` | Debug `user access status: send failed` with `error`. The heartbeat parked the agent on a refused credential and names the cause once |
| Any error after `ctx` ended | Nothing, because that is the shutdown |
| Anything else, `400 malformed_user_access_status`, `400 invalid_user_access_status`, `413 user_access_status_body_too_large` and `context.DeadlineExceeded` included | Warn `user access status: send failed` with `error`, on every send |

### What the Control Plane Does

The control plane keeps the latest state per node and never ages it, so a bridge that reported `opted_out` and went offline stays opted out until it reports `enabled`. While a bridge's report reads `opted_out`, the control plane answers a create or an update of a provider, and a device admission, on its bridge Resource with `409 bridge_user_access_opted_out`. It keeps the providers and devices stored before the opt-out and keeps delivering them with `enabled: true`. The opted-out bridge ignores them, and serves them again once a restart without the opt-out makes it report `enabled`.

Each report replaces the provider entries of the one before. A bridge that has not reported for three heartbeat intervals has its providers read `stale`, and a provider the latest report does not name reads `not_reported`. A control plane that predates the report answers `404`, and plexd keeps serving as the pull says. See [User access status](https://github.com/plexsphere/plexsphere/blob/27d679ef70d027731a76f3057214316f794bcbda/docs/reference/api/plexd-agent-contract.md#user-access-status) in plexsphere's agent contract.

## Local Status

`UserAccessStatus()` feeds the node API's `status.user-access` report: whether the last applied block enabled user access, and one entry per provider the manager holds, with its slug, kind, interface, health, reason, listen port, configured devices and connected devices. A bridge that opts out, and a node outside bridge mode, publish `{"enabled": false}`. See [`status.user-access`](../core/nodeapi.md#status-user-access) for the payload.

## UserAccessManager

```go
type UserAccessDeps struct {
    Access            AccessController
    Routes            RouteController
    ReleaseForwarding bool                        // give back each forwarding pair the manager claims (macOS)
    Rewriter          MeshSourceRewriter          // nil: this platform serves no provider
    Keys              *InterfaceKeyStore          // must not be nil
    Secrets           SecretValueFetcher          // must not be nil while Clients holds a client
    Clients           map[string]UserAccessClient // the vendor client of each vendor kind, by kind
    MeshInterface     string
    MeshCIDR          string                      // the Domain mesh CIDR; empty when the node has none
    ForwardPaths      hostfw.Paths                // the host firewall guard; nil does nothing
    DeviceRules       DeviceRules                 // nil applies no device rules
    Logger            *slog.Logger

    VendorTrafficOnInterface bool // a vendor client's users arrive on its interface; true on Linux alone
}

// DeviceRules applies the device rules of the providers.
// *policy.DeviceEnforcer implements it.
type DeviceRules interface {
    Apply(p policy.ProviderRules) error
    Keep(ifaces []string) error
}

func NewUserAccessManager(deps UserAccessDeps) *UserAccessManager
```

The manager is concurrent-safe through a mutex. `Apply`, `TakeRules`, `SyncSecretInventory` and `Retry` are called from the reconciler's goroutine alone. `DeviceRules` is `*policy.DeviceEnforcer`, which translates the rules and hands them to the platform's firewall (see [DeviceEnforcer](../networking/network-policy.md#deviceenforcer)).

| Method | Signature | Description |
|---|---|---|
| `Setup` | `() error` | Runs `CleanupUserAccess`, creates the context the vendor clients run under and marks the manager active. A failed cleanup fails `Setup` with `bridge: user access: clean up: <error>`, and `plexd up` with `plexd up: user access setup: <error>`. Idempotent while active |
| `Apply` | `(ctx context.Context, block api.UserAccessConfig)` | Serves the block whole (see [Applying the Block](#applying-the-block)); a no-op while inactive |
| `TakeRules` | `(block api.UserAccessConfig) (overdue bool)` | Brings the devices and the device rules of the providers it holds in line with the pulled block, ahead of `Apply`, and returns whether the caller has to apply the block itself (see [UserAccessPullHandler](#useraccesspullhandler)); a no-op that returns `false` while inactive or without `DeviceRules` |
| `SyncSecretInventory` | `(ctx context.Context, inventory []api.NodeStateSecret)` | Replaces the secret inventory the vendor providers read, then calls `Retry`; a no-op while inactive |
| `Retry` | `(ctx context.Context)` | Brings up again each provider that is down for a retried reason and whose next attempt is due (see [Retry](#retry)); a no-op while inactive |
| `Teardown` | `() error` | Stops every vendor client, disconnects one that a failed command left connected on macOS or Windows, removes every source rewrite and every interface, gives back each forwarding pair with `ReleaseForwarding`, cancels the clients' context and keeps the key files. It leaves the device rules in force; `plexd up` removes them once the mesh interface is gone. Idempotent; joins its errors |
| `ProviderReports` | `() []UserAccessProviderReport` | One report per provider with a valid, unrepeated id, in block order; nil while inactive |
| `ReportChanged` | `() <-chan struct{}` | Signalled, without blocking, when what `ProviderReports` returns may have changed; capacity 1 |
| `UserAccessStatus` | `() *api.UserAccessInfo` | The `status.user-access` payload; nil while inactive |

`Setup` exists because a killed process leaves its kernel interfaces behind, and the next `CreateInterface` for the same provider would fail on the name. The process the unit starts next removes them and brings each provider up again with its kept key, so a device connects again unchanged. `CleanupUserAccess` removes the nftables table `plexd-mesh-nat` for the same reason, and on macOS the rewrite lines of the pf anchor, which would otherwise tag the traffic of whichever device gets a freed `utunN` next. It leaves the device rules of a killed process alone on Linux, where they stay in force until the first `Apply` replaces or removes them, so the interface of a vendor client that still runs stays judged. On macOS the cleanup writes the anchor anew, without them, and on Windows nothing outlives the process.

The inventory is a map from Secret name to version, filtered as the node API's [secret index](../core/nodeapi.md#secretindexdispatchhandler) filters it: the first entry of a name counts, and a name outside the grammar or a version below 1 counts as not listed. The manager holds no inventory until the first `SyncSecretInventory`.

### Which device rules stay

`Apply` and `Retry` each end, after their joins, with one `DeviceRules.Keep` call. It names the interfaces whose rules stay and removes the rules of every other one, such as that of a provider whose `rules` turned absent, and what a killed process left. The rules stay on:

- the interface of every provider that is up under `rules`, and of a `tailscale` or `netbird` provider with `rules` also while it is down, because its client can run all the same;
- every interface the manager has closed.

To close an interface, the manager puts an empty rule set in force on it, so the bridge drops there what it drops under `rules: []`. It closes an interface on which something may still send although the current rules of no provider judge it:

- the interface of a `wireguard` provider that could not be removed;
- the interface of a vendor client that did not stop, or whose provider left the block while it was down;
- the interface of a `tailscale` or `netbird` provider whose rules could not be applied;
- the interface of a vendor client that was another provider's before, until the client has started for the new one;
- the interface of a vendor client that no provider the manager holds judges or is up on, from the first pull that lists a provider of its kind with `rules` until `Apply` handles that provider. Such a client can run since before plexd started.

An interface stays closed until the rules of a provider are in force on it, a provider without `rules` is up on it, or a later bring-up removes it. Every pull closes it again, in case an earlier call failed. A failed call is logged at Error as `bridge: user access: close interface failed`, and the earlier rules can still stand then. The manager forgets its closed interfaces when plexd stops. A provider that never carried `rules` leaves none.

`TakeRules` also closes the interface of a provider that a pull removes or rebuilds, until `Apply` does so (see [UserAccessPullHandler](#useraccesspullhandler)).

`Retry` makes no `Keep` call before the run's first `Apply`: it would name nothing and open the interface of a vendor client that a killed process left running. `Teardown` makes none either, because a client that did not stop has to stay judged until the mesh interface is gone. A failed `Keep` is logged at Error as `bridge: user access: remove device rules failed`, and the next pass makes it again.

## UserAccessReconcileHandler

```go
func UserAccessReconcileHandler(mgr *UserAccessManager, logger *slog.Logger) reconcile.ReconcileHandler
```

Returns a `reconcile.ReconcileHandler` that serves the pull's `bridge.user_access` block. `mgr` is nil on a bridge that opts out with `bridge.user_access_enabled: false`. The handler returns nil in every case: a provider that is down is retried by `UserAccessPullHandler`.

| `mgr` | Pulled block | What the handler does |
|---|---|---|
| any | nil snapshot | Returns nil |
| set | `Bridge` or `UserAccess` nil | Applies the zero block, which tears every provider down and deletes every key file |
| set | any block | Applies the block as it is; `Apply` serves providers only when `enabled` is `true` |
| nil | `enabled` true, at least one provider, and `diff.BridgeChanged` set | Logs the Warn `user access: the control plane enables user access, but bridge.user_access_enabled is false` with `providers=<n>`, and returns nil |
| nil | anything else | Returns nil without a log line |

Reconcile handlers run on every cycle with drift, a changed peer or policy included, so the Warn is gated on `BridgeChanged`: it is logged once per change of the pulled `bridge` block, the first pull after every start included.

## UserAccessPullHandler

```go
func UserAccessPullHandler(mgr *UserAccessManager) reconcile.DispatchHandler
```

The handler runs on the dispatch seam, on every successful pull, drift or not (see [DispatchHandler](../core/reconciliation.md#dispatchhandler)). A nil snapshot changes nothing. For any other the handler works in three steps:

1. `mgr.TakeRules` takes the pulled `bridge.user_access` block, or the zero block when the pull has none, and puts its devices and device rules in force on the providers the manager holds. It brings no provider up, starts no join and makes no `Keep` call. Without `DeviceRules` it does nothing, and `Apply` alone brings the devices in line.
2. A nil `desired.Secrets` keeps the inventory the manager holds and calls `mgr.Retry`; any other block goes to `mgr.SyncSecretInventory`, which calls `Retry` itself.
3. `mgr.Apply` serves the block when `TakeRules` returned `overdue`.

The rules go first, so that no retry brings a provider up under rules the pull has replaced, and so that a revoked rule takes effect before a retry waits for a vendor client's join and before a reconcile handler changes a mesh peer. A pull starts only when the one before has ended, its joins included. A rule revoked while a vendor client joins therefore stays in force until the join ends, up to 60 s for each client. What `TakeRules` does with a provider depends on what `Apply` is going to do with it (see steps 2, 3 and 5 of [Applying the Block](#applying-the-block)):

| `Apply` | `TakeRules` |
|---|---|
| keeps the provider | Takes its new entry over and brings its devices and rules in line (see [Changed devices and rules](#changed-devices-and-rules)) |
| removes or rebuilds it, and the old or the new entry carries `rules` | Closes its interface (see [Which device rules stay](#which-device-rules-stay)), and a provider that was up reads `policy_not_applied` until `Apply`. It stops the provider at once when the interface cannot be closed, and when it is a `tailscale` or `netbird` provider on macOS or Windows |
| removes or rebuilds it, and neither entry carries `rules` | Leaves it as it is |

`TakeRules` also shuts the client of a listed `tailscale` or `netbird` provider with `rules` that passes the [checks](#checks), when no held provider judges the client or is up on it, as at the first pull after a start: the host can have connected the client before, and minutes can pass until `Apply`, which runs after the joins of a retry and the changes to the mesh peers. It closes the client's interface. On macOS and Windows it disconnects the client instead, after it has dealt with the `wireguard` providers, because the command can take up to 10 s. It logs a command that fails at Error as `bridge: user access: disconnect client failed`, and `Apply` runs it again.

`TakeRules` returns `overdue` when the pull before this one already listed other providers than the manager holds and no `Apply` ran since. The reconciler calls no reconcile handler for a pull that equals the last state every handler applied. When a cycle changed the providers while another handler failed, and the next pull takes the change back, the manager therefore still holds the providers of the failed cycle. The handler serves the block itself at the second such pull, and a provider `TakeRules` closed stays down until then.

A pull whose only change is the `secrets` block reports no drift, so no reconcile handler would see a Secret the inventory newly lists, and a provider whose port was taken needs a retry whatever drifted. Dispatch handlers run before the reconcile handlers, so a cycle that brings a new provider and its Secret hands the inventory over before `Apply` reads it.

`cmd/plexd/cmd/up.go` registers `UserAccessReconcileHandler` whenever bridge mode runs, and `UserAccessPullHandler` only when the manager exists:

```go
if userAccessMgr != nil {
    reconciler.RegisterDispatchHandler(bridge.UserAccessPullHandler(userAccessMgr))
}
reconciler.RegisterHandler(bridge.UserAccessReconcileHandler(userAccessMgr, logger)) // nil on an opted-out bridge
```

## SSE Event Handling

There are no user access SSE handlers. The control plane emits a single `bridge_config_updated` event with an opaque payload; `bridge.HandleBridgeConfigUpdated` dispatches it to `TriggerReconcile()`, and the handlers above serve the block of the authoritative state snapshot. `node_secrets_updated` also only triggers a pull, whose `secrets` block reaches `UserAccessPullHandler`.

## AccessController

Interface abstracting the WireGuard interface of a `wireguard` provider.

```go
var ErrListenPortInUse = errors.New("listen port in use")

type AccessController interface {
    CreateInterface(name string, privateKey []byte, listenPort int, address string) error
    RemoveInterface(name string) error
    RemoveInterfaces(prefix string) error
    ConfigurePeer(iface, publicKey string, allowedIPs []string, psk string) error
    RemovePeer(iface, publicKey string) error
    PeerHandshakes(iface string) (map[string]time.Time, error)
}
```

| Method | Description |
|---|---|
| `CreateInterface` | Creates the interface, configures the 32-byte private key and the listen port, assigns `address` (a CIDR; empty leaves the interface unnumbered) and brings it up. A failure after the interface exists removes it again. A name that exists fails with an error wrapping `os.ErrExist` |
| `RemoveInterface` | Removes the interface by name; idempotent |
| `RemoveInterfaces` | Removes every WireGuard interface whose name starts with the prefix; idempotent |
| `ConfigurePeer` | Adds or updates a peer; idempotent |
| `RemovePeer` | Removes a peer by public key; idempotent |
| `PeerHandshakes` | The latest handshake of every peer, keyed by its public key in standard base64; the zero time for a peer that never completed one |

`NetlinkAccessController` (`access_controller_linux.go`) implements it on Linux through netlink and `wgctrl`. The kernel binds a WireGuard device's listen port when the device comes up, and again when the port changes on a device that is up, so a port another socket holds surfaces as `EADDRINUSE` from `LinkSetUp` or from `ConfigureDevice`. The controller wraps such an error with `ErrListenPortInUse`, which is what makes the manager report `bind_failed`; step 7 of the systemd suite's user access phase checks that a provider on the port `plexd0` holds reads `bind_failed` (see [Systemd E2E Test](../development/systemd-e2e-test.md#_18-user-access-through-a-bridge)). `RemoveInterfaces` refuses an empty prefix, which would match the mesh interface. It lists the links again while the kernel reports the dump as interrupted, up to three times.

`WGAccessController` (`access_controller_wg.go`) implements it on macOS and Windows over the platform `WGController`, a utun device or a Wintun adapter on the [userspace backend](../networking/wireguard.md#userspace-backend). It passes the key and the address through, reads handshakes through `wireguard.PeerStatsReader`, and returns nil from `RemoveInterfaces`, since a userspace device ends with its process. It also implements `wireguard.OSInterfaceNamer`: `OSInterfaceName` reports the kernel's name of an interface, a `utunN` on macOS and the configured name on Windows. wireguard-go binds the listen port when it brings the device up, and the controller wraps the bind's `EADDRINUSE`, on Windows also `WSAEADDRINUSE`, with `ErrListenPortInUse`. `plexd up` builds it on both platforms, and the providers of a macOS or a Windows bridge are served through it. On Windows `newAccessController` sets the mesh rewriter on the controller's `WindowsController`, so the device of every provider is wrapped (see [Windows](#windows)).

## MeshSourceRewriter

```go
const UserAccessInterfacePrefix = "wg-ua-"

type MeshSourceRewriter interface {
    AddMeshSourceRewrite(fromIface, meshIface string) error
    RemoveMeshSourceRewrite(fromIface, meshIface string) error
    ResetMeshSourceRewrite() error
}

// CleanupUserAccess removes what a killed process left behind:
// access.RemoveInterfaces(UserAccessInterfacePrefix) and, with a rewriter,
// rewriter.ResetMeshSourceRewrite(). A nil access or rewriter is skipped;
// both run, and their errors are joined.
func CleanupUserAccess(access AccessController, rewriter MeshSourceRewriter) error
```

`NetlinkRouteController` implements the rewriter on Linux in an IPv4 nftables table of its own, `plexd-mesh-nat`, with one chain `postrouting` (type nat, hook postrouting, priority srcnat). `AddMeshSourceRewrite` adds one rule per provider interface, `iifname <fromIface> oifname <meshIface> counter masquerade`, tagged with the interface's name; masquerade gives the packet the address of the mesh interface, the bridge's mesh address. See [Netlink Route Controller](netlink-route-controller.md#mesh-source-rewrite).

`policy.PFController` implements it on macOS in its pf anchor `com.apple/plexd`: a `nat pass` line per mesh interface that matches the tag `plexd-mesh-rewrite`, and per provider interface two filter lines, one of which sets the tag on what arrives there. For an interface with device rules those two lines are left out, and the lines of its device rules set the tag on what a rule allows. See [Mesh Source Rewrite](../networking/pf-wfp-firewall.md#mesh-source-rewrite).

`wireguard.MeshRewriter` implements it on Windows inside the plexd process: it wraps the tun of every device a `WindowsController` with the rewriter creates, and translates between the provider's device and the mesh device, after it has judged what a device sends by the provider's device rules. `AddMeshSourceRewrite` for an interface that is no device of the process, such as a vendor client's, returns nil and adds nothing. See [In-process mesh source rewrite](../networking/wireguard.md#in-process-mesh-source-rewrite).

The rewriter is a dependency of its own, not a method of `NATController`, so a NAT backend need not implement it; the WinNAT backend does not. `plexd up` builds it with `newMeshSourceRewriter(routeCtrl, fwCtrl, meshRewriter)`, which returns the `NetlinkRouteController` on Linux, the `PFController` on macOS and `meshRewriter` on Windows, an untyped nil for a nil one; other builds return nil, which makes every provider that passes its checks read `kind_not_served`.

## InterfaceKeyStore

```go
func NewInterfaceKeyStore(dir string) *InterfaceKeyStore
func (s *InterfaceKeyStore) LoadOrCreate(id string) (wgtypes.Key, error)
func (s *InterfaceKeyStore) Prune(keep map[string]struct{}) error
```

`plexd up` builds the store over `<data_dir>/user-access`. `LoadOrCreate` returns the key stored for the id, and generates, writes and returns one when there is none (see [The Key File](#the-key-file)). `Prune` deletes the key file of every id not in `keep`; a directory that does not exist is no error, and a failed deletion does not stop the others. The store is safe for concurrent use and carries no user access wording: site-to-site tunnels keep their keys in `<data_dir>/site-to-site` with the same store (see [The Key File](site-to-site-vpn.md#the-key-file)).

## Wiring in plexd up

Step 5e of `plexd up` builds the manager on a bridge that does not opt out:

```go
deviceFW := deviceFirewall(fwCtrl, meshRewriter, enforcer.ConnLogger())
var deviceRules bridge.DeviceRules
if cfg.Policy.IsEnabled() && deviceFW != nil {
    deviceRules = policy.NewDeviceEnforcer(deviceFW, enforcer.ConnLogger(),
        wgMgr.OSInterfaceName(), wgMgr.MeshPrefix(), logger)
}
userAccessMgr = bridge.NewUserAccessManager(bridge.UserAccessDeps{
    Access:   accessController(logger, meshRewriter),
    Routes:   routeCtrl,
    Rewriter: meshSourceRewriter(routeCtrl, fwCtrl, meshRewriter),
    Keys:     bridge.NewInterfaceKeyStore(filepath.Join(cfg.DataDir, "user-access")),
    Secrets:  secrets, // nodeSecretFetcher
    Clients: map[string]bridge.UserAccessClient{
        api.UserAccessKindTailscale: bridge.NewTailscaleProvider(bridge.NewStdCommandExecutor(), logger),
        api.UserAccessKindNetbird:   bridge.NewNetbirdProvider(bridge.NewStdCommandExecutor(), logger),
    },
    MeshInterface:     wgMgr.OSInterfaceName(),
    MeshCIDR:          userAccessMeshCIDR(wgMgr.MeshPrefix()),
    ReleaseForwarding: forwardingKnobIsShared,
    ForwardPaths:      guard,
    DeviceRules:       deviceRules,
    Logger:            logger,

    VendorTrafficOnInterface: vendorTrafficOnInterface,
})
if err := userAccessMgr.Setup(); err != nil {
    return fmt.Errorf("plexd up: user access setup: %w", err)
}
```

`wgMgr.OSInterfaceName()` is the name the operating system knows the mesh interface by: the configured name on Linux and Windows, its `utunN` on macOS. `meshRewriter` is what `newMeshRewriter` built before the mesh device: a `wireguard.MeshRewriter` on a Windows bridge that does not opt out of both user access and site-to-site tunnels, nil on every other node and platform. `plexd up` has set it on the mesh device's controller already, and `newAccessController` sets it on the providers' controller; the other platforms ignore the parameter. `forwardingKnobIsShared` is `true` on macOS alone. `userAccessMeshCIDR` returns the Domain mesh prefix, masked to its network, and an empty string for a prefix that is not valid or covers a single address: the WireGuard manager falls back to the mesh IP's `/32` when the identity carries no usable `domain_mesh_cidr`, and a route to the bridge alone would reach no other node. `accessController` and `meshSourceRewriter` hold `newAccessController` and `newMeshSourceRewriter`; the tests replace them.

`deviceFirewall` holds `newDeviceFirewall(fw, rewriter, sink)`, which returns the platform's backend for device rules: the `NftablesController` on Linux, the `PFController` on macOS, and on Windows `meshRewriter`, which also gets the connection logger as its sink. Any other build gets an untyped nil. `plexd up` builds the `DeviceEnforcer` only with `policy.enabled` on and a backend. Without it `DeviceRules` stays nil and the manager applies no device rule. The same condition makes the heartbeat declare `user_access_policy`, whether or not WireGuard came up: without a mesh prefix the enforcer refuses every set, so a provider with `rules` reads `policy_not_applied`. `vendorTrafficOnInterface` is `true` on Linux alone.

With `policy.enabled: false` step 5e removes, after `Setup`, the device rules an earlier run left. A failed `Setup` ends the start, whatever `policy.enabled` says, and those rules stay in force, because an interface of that run may still forward.

The shutdown sequence calls `Teardown` after the ingress manager's and logs a failure as `user access teardown error`. It removes the device rules last, with `Keep(nil)` after `wgMgr.Teardown` has deleted the mesh interface. When the mesh interface could not be deleted the rules stay, because it may still forward. A failed removal is logged as `device rules teardown error`.

## API Types

### UserAccessConfig

`api.BridgeSnapshot.UserAccess`, present-but-nullable.

```go
type UserAccessConfig struct {
    Enabled   bool                 `json:"enabled"`
    Providers []UserAccessProvider `json:"providers"`
}

type UserAccessProvider struct {
    ID             string             `json:"id"`
    Slug           string             `json:"slug"`
    Kind           string             `json:"kind"`
    ListenPort     int                `json:"listen_port,omitempty"`
    AddressPool    string             `json:"address_pool,omitempty"`
    MaxDevices     int                `json:"max_devices,omitempty"`
    Devices        []UserAccessDevice `json:"devices,omitempty"`
    AuthSecretName string             `json:"auth_secret_name,omitempty"`
    Rules          []UserAccessRule   `json:"rules,omitzero"`
}

type UserAccessDevice struct {
    ID        string `json:"id"`
    Slug      string `json:"slug"`
    PublicKey string `json:"public_key"`
    Address   string `json:"address"`
}

type UserAccessRule struct {
    DeviceID        string     `json:"device_id,omitempty"`
    Protocol        string     `json:"protocol"`
    DestinationCIDR string     `json:"destination_cidr"`
    Ports           *PortRange `json:"ports,omitempty"`
    Log             bool       `json:"log,omitempty"`
}

const (
    UserAccessKindWireGuard = "wireguard"
    UserAccessKindTailscale = "tailscale"
    UserAccessKindNetbird   = "netbird"
)

func ValidUserAccessProviderID(s string) bool // the check of ValidIngressRuleID
```

`Rules` is nil for an absent member and for `null`, and empty but not nil for `[]`. `omitzero` keeps the two apart when plexd stores the block, so a restart does not turn `[]`, which allows nothing, into an absent list, which is forwarded unfiltered (see [Stored state](../core/reconciliation.md#stored-state)).

The reconciler's snapshot copies the providers, each provider's devices and its rules with their ports, so a change to a copy leaves the stored snapshot as it was. `StateDiff.BridgeChanged` covers the block, a change from an absent `rules` to `[]` included.

The report's types, `UserAccessStatusRequest`, `UserAccessStatusProvider` and `UserAccessStatusResponse`, are listed in [API Types](../core/api-types.md#user-access-status), and the local payload `UserAccessInfo` in [`status.user-access`](../core/nodeapi.md#status-user-access).

## Error Prefixes

| Source | Prefix |
|---|---|
| `Config.Validate` | `bridge: config: user access requires bridge mode to be enabled` |
| `UserAccessManager.Setup` | `bridge: user access: clean up: ` |
| `plexd up` (setup) | `plexd up: user access setup: ` |
| `UserAccessManager.Teardown` (client) | `bridge: user access: stop <kind> client: ` |
| `UserAccessManager.Teardown` (interface) | `bridge: user access: remove interface <iface>: ` |
| `UserAccessManager.Teardown` (rewrite) | `bridge: user access: remove mesh source rewrite <iface>: ` |
| `UserAccessManager.Teardown` (forwarding, with `ReleaseForwarding`) | `bridge: user access: release forwarding <iface>: ` |
| The `error` of a provider down for its forwarding | `enable forwarding: ` |
| The `error` of a provider down for its source rewrite | `add mesh source rewrite: ` |
| The `error` of a provider down for its device rules (`DeviceEnforcer.Apply`) | `policy: device rules of provider "<id>": ` |
| `InterfaceKeyStore` | `bridge: key store: ` |

The text after the prefix of the device rules is `rule <i>: <cause>` for a rule plexd cannot translate, with the rule's position in `rules` counted from 0, `the mesh prefix is not known` while WireGuard did not come up on the bridge, and otherwise the firewall's own error, which starts with `policy: nftables: apply device rules: ` on Linux, `policy: pf: apply device rules: ` on macOS and `wireguard: apply device rules: ` on Windows.

In the rewrite and forwarding prefixes `<iface>` is the name the operating system knows the interface by, a `utunN` on macOS. The `error` of a provider down for one of the checks is the text the [Checks](#checks) table lists; the others are `this platform has no mesh source rewrite` (a build without a rewriter), `kind "<kind>" is not known`, `no <kind> client is built in`, `the node has no mesh CIDR to advertise`, `this platform cannot judge the traffic of a <kind> client, so plexd disconnects it` (with the error of a disconnect that failed behind it), `device <id> still holds the address <address> of device <id>`, `the secret inventory does not list "<name>"` and `the client reports no interface`. The controller carries prefixes of its own:

| Step | Prefix |
|---|---|
| Private key parse | `bridge: access: parse private key:` |
| Address parse | `bridge: access: parse address "<cidr>":` |
| Interface creation | `bridge: access: create interface <name>:` |
| Device configuration (key, port) | `bridge: access: configure device:` |
| Address assignment | `bridge: access: configure address <cidr>:` |
| Bringing the interface up | `bridge: access: set interface up:` |
| Removal after a failed create | `bridge: access: remove interface <name> after a failed create:` |
| Interface removal | `bridge: access: remove interface:` |
| Removal by prefix | `bridge: access: remove interfaces:` |
| Handshake read | `bridge: access: peer handshakes:` |
| Opening wgctrl | `bridge: access: open wgctrl:` |
| Peer public key decode | `bridge: access: decode public key:` |
| Peer public key parse | `bridge: access: parse public key:` |
| Allowed IP parse | `bridge: access: parse allowed IP "<cidr>":` |
| PSK decode | `bridge: access: decode psk:` |
| PSK parse | `bridge: access: parse psk:` |
| Peer programming | `bridge: access: configure peer:` |
| Peer removal | `bridge: access: remove peer:` |

On Linux the `configure device` and `set interface up` errors of a taken port read `bridge: access: <step>: listen port in use: <cause>`. On macOS and Windows a taken port reads `bridge: access: create interface <name>: listen port in use: <cause>`, because wireguard-go binds the port inside the create; on Windows the cause is `WSAEADDRINUSE`. The address parse, the device configuration, the removal after a failed create, the removal by prefix and the opening of wgctrl are steps of the Linux controller alone. On macOS and Windows the text after a prefix is the `wireguard:` controller's own message.

## Logging

All user access log entries use `component=bridge`, the reporter's included, except `user access teardown error`, `device rules teardown error` and `bridge subsystem initialized`, which `plexd up` logs without it, and `applied device rules` and `device rule allowed connection`, which carry `component=policy`. `bridge subsystem initialized` carries `user_access=false` on a bridge that opts out.

| Level | Message | Keys |
|---|---|---|
| `Info` | `user access manager started` | (none) |
| `Info` | `user access manager stopped` | (none); logged by a `Teardown` without errors |
| `Info` | `user access provider up` | `provider_id`, `slug`, `kind`, `interface`, and `listen_port` for a `wireguard` provider |
| `Warn` | `user access provider down` | `provider_id`, `slug`, `kind`, `reason`, `error`; once per change of the provider's reason, once per changed `rules` that could not be applied, once per other `error` of a repeated `policy_not_applied`, and once while the block lists a provider without state |
| `Info` | `user access provider removed` | `provider_id`, `interface` (empty for a provider that was down); not logged when a changed provider is rebuilt |
| `Info` | `applied device rules` | `provider_id`, `interface`, `count`: the interface by the operating system's name, and the number of rules handed to the firewall, without those no served device can match (see [Translation](../networking/network-policy.md#translation)); once per changed set, and with `count` 0 also when the manager closes an interface (see [Which device rules stay](#which-device-rules-stay)) |
| `Info` | `device rule allowed connection` | `provider_id`, `device_id` when the rule names a device, `rule` (the position in `rules`), `direction`, `protocol`, `src`, `dst`, and `dst_port` for TCP and UDP (see [Connection logging](../networking/network-policy.md#connection-logging)) |
| `Info` | `user access provider has no device rules, its traffic is forwarded unfiltered` | `provider_id`, `slug`, `kind`; once while it lasts, and not with `policy.enabled: false` |
| `Info` | `user access: policy enforcement is off, device traffic is forwarded unfiltered` | (none); logged by step 5e of `plexd up` with `policy.enabled: false` |
| `Warn` | `user access device not served` | `provider_id`, `device_id`, `reason`, and `error` for `configure_failed`; once while the skip lasts |
| `Warn` | `user access: the control plane enables user access, but bridge.user_access_enabled is false` | `providers`; once per change of the pulled `bridge` block, on a bridge that opts out |
| `Warn` | `bridge: config: user access keys are ignored, the control plane delivers providers` | `keys`; logged by step 5e of `plexd up` |
| `Info` | `user access: opted out by bridge.user_access_enabled, no provider is served` | (none); logged by step 5e of `plexd up` on a bridge that opts out |
| `Info` | `user access status: reporter started` | `interval`, `state` |
| `Info` | `user access status: reported` | `state`, `providers`; logged for the first accepted send |
| `Info` | `user access status: control plane does not accept user access status reports, retrying every interval` | `status`, `code`; logged on entering the not-served state only |
| `Info` | `user access status: control plane accepts user access status reports` | (none); logged once after a not-served phase |
| `Warn` | `user access status: rejected, this node was removed` | `code`; logged on every send |
| `Warn` | `user access status: send failed` | `error` |
| `Warn` | `user access status: more providers than a report carries, reporting the first 256` | `providers`; once on entering that state |
| `Debug` | `user access status: accepted` | `state`, `providers`, `accepted_at` |
| `Debug` | `user access status: send failed` | `error`; logged instead of the Warn while the client holds a refused credential (`api.ErrCredentialRefused`) |
| `Debug` | `bridge: user access: read handshakes failed` | `provider_id`, `interface`, `error` |
| `Error` | `bridge: user access: clean up failed` | `error`; logged by step 5e of `plexd up` on a bridge that opts out |
| `Error` | `bridge: user access: tear down provider failed` | `provider_id`, `interface`, `error` |
| `Error` | `bridge: user access: remove interface failed` | `provider_id`, `interface`, `error`; logged when a failed bring-up cannot remove the interface |
| `Error` | `bridge: user access: close interface failed` | `provider_id`, `interface` by the operating system's name, `error`; the earlier rules can still stand there, and the next pull tries again |
| `Error` | `bridge: user access: prune keys failed` | `error` |
| `Error` | `bridge: user access: remove device failed` | `provider_id`, `device_id`, `error` |
| `Error` | `bridge: user access: stop client failed` | `provider_id`, `kind`, `error` |
| `Error` | `bridge: user access: disconnect client failed` | `provider_id`, `kind`, `error`; logged on macOS and Windows when `TakeRules` could not disconnect the client of a provider the manager does not serve yet |
| `Error` | `bridge: user access: remove device rules failed` | `error`; the next `Apply` or `Retry` tries again. Also logged by step 5e of `plexd up`, on a bridge that opts out or runs with `policy.enabled: false` |
| `Error` | `bridge: user access: release forwarding failed` | `provider_id`, `interface`, `error`; logged when a failed bring-up cannot give its forwarding pair back (macOS); the provider keeps `setup_failed` |
| `Error` | `user access teardown error` | `error`; logged by the shutdown of `plexd up` |
| `Error` | `device rules teardown error` | `error`; logged by the shutdown of `plexd up` when the device rules could not be removed |
| `Info` | `access interface created` | `interface`, `listen_port` |
| `Info` | `access interface removed` | `interface` |
| `Debug` | `access interface addressed` | `interface`, `address` |
| `Debug` | `access peer configured` | `interface` |
| `Debug` | `access peer removed` | `interface` |
| `Info` | `mesh source rewrite not needed, the interface is no device of this process` | `from_iface`, `mesh_iface`; on Windows, for a vendor client's interface |
| `Warn` | `mesh source rewrite dropped packets` | `reason`, `count`; on Windows, at most once per 60 s per reason. What no device rule allows counts under `reason` `device_rules` |

No log line and no error carries a key or a Secret's value. The vendor clients' own lines are listed in [VPN Providers](vpn-providers.md#logging), and the source rewrite's in [Netlink Route Controller](netlink-route-controller.md#mesh-source-rewrite) for Linux, in [pf & WFP Firewall Controllers](../networking/pf-wfp-firewall.md#mesh-source-rewrite) for macOS and in [In-process mesh source rewrite](../networking/wireguard.md#drops-and-log-lines) for Windows.
