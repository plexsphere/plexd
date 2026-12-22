---
title: Public Ingress
package: internal/bridge
feature: PXD-0014
---

# Public Ingress

Public ingress lets a bridge node publish services that run on nodes of its Domain. A client outside the mesh connects to a public TCP port of the bridge, or sends datagrams to a public UDP port, and the bridge forwards the connection or the datagrams over the mesh to a port on one of the rule's target nodes. Each published service is a rule of the `bridge.ingress` block of the bridge's state pull, which an operator authors on the bridge Resource in the control plane.

Each rule has a protocol, `tcp` or `udp`. The bridge opens one TCP listener per distinct listen port of the `tcp` rules and one UDP socket per listen port of the `udp` rules, so a `tcp` and a `udp` rule can share a port number. A TCP port with a rule that names no `sni_host` forwards every connection without reading it. On a port whose rules name hosts, the bridge reads the server name of each connection's TLS ClientHello and routes by it, so several HTTPS services share port 443. A `passthrough` rule forwards the TLS session to the target unchanged. A `terminate` rule ends TLS at the bridge with the certificate of the Secret it names, and an `acme` rule with a certificate the bridge obtains from an ACME CA; both forward plaintext to the target. A `terminate` or `acme` rule with `client_auth` admits only a client whose certificate chains to one of the rule's client authorities (see [Client Certificates](#client-certificates)). A `terminate` or `acme` rule without request conditions holds its host alone, and the bridge copies the plaintext of each connection to its target. Rules with request conditions, a path prefix and header conditions, share one listen port and host: the bridge reads each HTTP request on such a host and forwards it to a target of the one rule the request matches (see [Routing a Request](#routing-a-request)). A `udp` rule is a `passthrough` rule without a host: the bridge keeps one flow per client address and port, sends each datagram unchanged to the flow's target, and returns the target's answers to the client (see [Forwarding Datagrams](#forwarding-datagrams)).

A rule names one to eight targets. The bridge forwards each connection, request or client flow of the rule to one of them by round robin, dials the next target when a dial fails, and passes a target whose dial failed over for 30 s (see [Several Targets](#several-targets)).

## Data Flow

![Public internet clients open TCP connections or send UDP datagrams to a listen port of the bridge node, which runs one listener per listen port and protocol. On the plain port :2222 a connection goes to the target dial without being read. On the UDP port :53 the bridge keeps one flow per client address, and each flow's datagrams go to the target dial. On the SNI port :443 the bridge peeks the ClientHello and matches the server name; a passthrough rule replays the peeked bytes, and a terminate or acme rule ends TLS at the bridge. A terminating host whose rules have no conditions then copies bytes, and one whose rules have conditions reads each request and routes it by path and headers to one rule. All three paths go on to dial a target over plexd0, which reaches the address and port of one entry of the rule's targets on its target node. IngressReconcileHandler calls IngressManager.Apply, which swaps the ingressTable of each port in place. IngressSecretInventoryHandler supplies the terminate certificates, and ACMEManager the acme certificates and the challenges on :443.](../../diagrams/bridge-public-ingress.svg)

The control plane delivers the block in the state pull and announces a change with a `bridge_config_updated` event, which only triggers a pull (see [SSE event handling](#sse-event-handling)). `IngressReconcileHandler` hands the block to `IngressManager.Apply`, which plans the rules, opens and closes listeners and UDP sockets, swaps each TCP port's routing table and each UDP port's route, and then configures the ACME account. `IngressSecretInventoryHandler` hands the pull's secret inventory to `IngressManager.SyncSecretInventory` on every successful pull, which loads, replaces and drops the certificates of the `terminate` rules (see [Certificates from the Secret Store](#certificates-from-the-secret-store)). The certificates of the `acme` rules come from `ACMEManager` (see [ACME and SNI Routing](acme-sni.md)). The [desktop relay](desktop-relay.md#the-relay-over-tls) claims one host on the listener of its TLS port with `IngressManager.SetDesktopRelayClaim`, and the manager hands that host's TLS clients to the relay (see [Desktop Relay Claim](#desktop-relay-claim)).

The bridge's dial to a target, and every datagram it sends to the target of a `udp` rule, is traffic the bridge itself sends over the mesh, which its compiled policy governs (see [What the rules govern](../networking/pf-wfp-firewall.md#what-the-rules-govern)). A rule grants no allow of its own: the policy needs a rule that allows TCP from the bridge's mesh IP to each target's address and port for a `tcp` rule, and one that allows UDP for a `udp` rule. A Project's allow-all policy covers every mesh address. On Linux the target's answers to a `udp` rule's datagrams need no rule of their own: they travel in the reply direction of the flow the bridge's datagram opened (see [Connection Tracking](../networking/nftables-firewall.md#connection-tracking)). Without such a rule the dial or the send fails, the bridge logs `bridge: ingress: dial target failed` with `reason=policy_denied`, and the target's entry in the [ingress status report](#rule-entries) reads `dial` `failed` with `dial_reason` `policy_denied`, as does the rule's own `dial` once no target of the rule took a connection, request or client flow. Where a firewall backend drops a blocked datagram without an error, a `udp` rule reads `succeeded` instead (see [Rule Entries](#rule-entries)).

## The bridge.ingress Block

The block is the control plane's `NodeStateBridgeIngress`, each rule a `NodeStateBridgeIngressRule`, each target of a rule a `NodeStateBridgeIngressRuleTarget`, and its `acme` member a `NodeStateBridgeIngressACME`. The agent contract's `## Public ingress` section in plexsphere's `docs/reference/api/plexd-agent-contract.md` defines it, its section `### Several targets` defines how a bridge spreads a rule over its targets, its sections `### Terminate rules` and `### ACME rules` define where the certificates come from, its section `### Request conditions` defines how a bridge hands each request of a shared host to one rule, and its section `### Client certificates` defines which clients a rule with `client_auth` admits. The pull lists the rules by `slug` ascending. A bridge with one `tcp` rule per mode, the `acme` one on two target nodes and with a client certificate requirement, two `terminate` rules that share one host by their request conditions, one plain TCP rule and one UDP rule pulls:

```json
"bridge": {
  "ingress": {
    "enabled": true,
    "rules": [
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f1",
        "slug": "api",
        "protocol": "tcp",
        "listen_port": 443,
        "mode": "acme",
        "sni_host": "api.example.com",
        "targets": [
          { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", "address": "10.42.0.7", "port": 8443 },
          { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", "address": "10.42.0.8", "port": 8443 }
        ],
        "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
        "target_address": "10.42.0.7",
        "target_port": 8443,
        "client_auth": {
          "ca_bundle": "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU…\n-----END CERTIFICATE-----\n"
        }
      },
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f2",
        "slug": "apps",
        "protocol": "tcp",
        "listen_port": 443,
        "mode": "passthrough",
        "sni_host": "*.apps.example.com",
        "targets": [
          { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", "address": "10.42.0.8", "port": 443 }
        ],
        "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2",
        "target_address": "10.42.0.8",
        "target_port": 443
      },
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f5",
        "slug": "dns",
        "protocol": "udp",
        "listen_port": 53,
        "mode": "passthrough",
        "targets": [
          { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", "address": "10.42.0.7", "port": 53 }
        ],
        "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
        "target_address": "10.42.0.7",
        "target_port": 53
      },
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f3",
        "slug": "mqtt",
        "protocol": "tcp",
        "listen_port": 8883,
        "mode": "terminate",
        "sni_host": "mqtt.example.com",
        "targets": [
          { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", "address": "10.42.0.7", "port": 1883 }
        ],
        "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
        "target_address": "10.42.0.7",
        "target_port": 1883,
        "certificate_secret_name": "mqtt-cert"
      },
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f6",
        "slug": "shop-api",
        "protocol": "tcp",
        "listen_port": 443,
        "mode": "terminate",
        "sni_host": "shop.example.com",
        "targets": [
          { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", "address": "10.42.0.8", "port": 8080 }
        ],
        "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2",
        "target_address": "10.42.0.8",
        "target_port": 8080,
        "certificate_secret_name": "shop-cert",
        "conditions": {
          "path_prefix": "/api"
        },
        "strip_path_prefix": true
      },
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f7",
        "slug": "shop-web",
        "protocol": "tcp",
        "listen_port": 443,
        "mode": "terminate",
        "sni_host": "shop.example.com",
        "targets": [
          { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1", "address": "10.42.0.7", "port": 3000 }
        ],
        "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1",
        "target_address": "10.42.0.7",
        "target_port": 3000,
        "certificate_secret_name": "shop-cert",
        "conditions": {
          "path_prefix": "/"
        }
      },
      {
        "id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f4",
        "slug": "ssh",
        "protocol": "tcp",
        "listen_port": 2222,
        "mode": "passthrough",
        "targets": [
          { "node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2", "address": "10.42.0.8", "port": 22 }
        ],
        "target_node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2",
        "target_address": "10.42.0.8",
        "target_port": 22
      }
    ],
    "acme": {
      "directory_url": "https://acme-v02.api.letsencrypt.org/directory",
      "contact_email": "ops@example.com"
    }
  }
}
```

| Field | Type | Description |
|---|---|---|
| `id` | string | The rule's id. The bridge tells rules apart by it |
| `slug` | string | The rule's name within the bridge Resource; logs and listener conflicts name it |
| `protocol` | string, optional | `tcp` or `udp`. A `tcp` rule forwards the connections that reach its listen port, and a `udp` rule the datagrams (see [Forwarding Datagrams](#forwarding-datagrams)). A rule without it, as a control plane older than [plexsphere/plexsphere#1110](https://github.com/plexsphere/plexsphere/pull/1110) sends it, is a `tcp` rule. A `udp` rule is a `passthrough` rule without `sni_host` |
| `listen_port` | int | The public port, 1 to 65535, on all of the node's addresses: a TCP port for a `tcp` rule and a UDP port for a `udp` rule |
| `mode` | string | `passthrough`, `terminate` or `acme` (see [Modes](#modes)) |
| `sni_host` | string, optional | The server name the rule matches, in lowercase: an exact name, or `*.` and a suffix for one label in place of the `*`. A rule without it is the only rule on its port |
| `targets` | array, optional | The rule's targets, 1 to 8, in the order the operator wrote them, which is the round-robin order (see [Several Targets](#several-targets)). Each entry carries `node_id`, the target node, which is not dialed; `address`, the target node's mesh address, IPv4 or IPv6, without brackets; and `port`, the port the bridge dials on the target, 1 to 65535. No two entries name the same `node_id` and `port`, while one node may appear with several ports. A rule without the member, as a control plane older than [plexsphere/plexsphere#1120](https://github.com/plexsphere/plexsphere/pull/1120) sends it, has one target: the three members below |
| `target_node_id` | string | Deprecated: the `node_id` of the first entry of `targets`. The bridge reads it only for a rule without `targets` |
| `target_address` | string | Deprecated: the `address` of the first entry of `targets`. The bridge reads it only for a rule without `targets` |
| `target_port` | int | Deprecated: the `port` of the first entry of `targets`. The bridge reads it only for a rule without `targets` |
| `certificate_secret_name` | string, `terminate` only | The Secret of the bridge's Project that holds the rule's certificate chain and key, one PEM document (see [Certificates from the Secret Store](#certificates-from-the-secret-store)). The bridge ignores it on the other modes |
| `conditions` | object, `terminate` and `acme` only, optional | The request conditions: `path_prefix`, a path the request path equals or continues with `/` after, and `headers`, at most 8 entries of a `name` and a `value`, each a field the request carries with exactly that value. A request must match all of them. A rule has conditions when it names a path prefix, a header, or both; a rule whose member is absent, `null` or empty, or holds an empty `headers`, has none. Rules with conditions share their listen port and host, and the bridge hands each request to one of them (see [Routing a Request](#routing-a-request)) |
| `strip_path_prefix` | bool, optional | The bridge removes the matched `path_prefix` from the front of the path the target receives, forwards `/` when nothing is left, and keeps the query. Only a rule whose `path_prefix` is present and not `/` carries it, and only when it is `true` |
| `client_auth` | object, `terminate` and `acme` only, optional | The rule's client certificate requirement. Its one member, `ca_bundle`, holds the rule's client authorities: 1 to 8 CA certificates as PEM `CERTIFICATE` blocks, each without headers, in the form the control plane stores. The bridge admits only a client whose certificate chains to one of them (see [Client Certificates](#client-certificates)). Presence is the requirement: a rule whose member is absent or `null` has none, and `{}` or an empty `ca_bundle` is a bundle the bridge cannot build its authorities from, which serves no client. The control plane sends no member for a rule without the requirement |

The `enabled` member is the control plane's switch for the block: a bridge serves the rules only when it is `true` and the bridge's local configuration does not opt out (see [Activation](#activation)). The control plane sends `true` on every block it delivers, and a bridge without rules gets no block at all.

The `acme` member is the ACME account the block's `acme` rules share. The control plane sends it exactly when the block holds an `acme` rule:

| Field | Type | Description |
|---|---|---|
| `directory_url` | string | The ACME directory (RFC 8555) the bridge registers its account at and orders certificates from. The bridge accepts only an absolute https URL, and only one that `bridge.acme_directory_urls` lists when that list is not empty (see [The ACME Account](acme-sni.md#the-acme-account)) |
| `contact_email` | string, optional | The contact the account registers with. Without it the account has no contact |

The block is whole: a rule missing from a later pull is removed, and a port no rule names any more is closed. An `ingress` child that is absent or `null` closes every listener of a rule. An `ingress` child with an empty or `null` rule list does the same, and so does a block whose `enabled` is `false` or absent, whatever rules it lists. The ports of the desktop relay's claim stay open, since the relay's own block sets the claim (see [Desktop Relay Claim](#desktop-relay-claim)). A changed `enabled`, `acme` member, `certificate_secret_name` or `client_auth` is bridge drift like any other change to the block.

## Activation

A bridge serves the pulled block when three conditions hold:

1. It runs in bridge mode: `mode: bridge` and `bridge.enabled: true`.
2. Its local configuration does not opt out: `bridge.ingress_enabled` is absent or `true`.
3. The block carries `enabled: true`.

The control plane sends `enabled: true` on every block, so the bridge host's configuration decides. A bridge with `bridge.ingress_enabled: false` opts out: it serves no ingress rule and opens no listener for one, whatever the pull says, and `bridge subsystem initialized` reads `ingress=false`. What else it builds depends on the [desktop relay](desktop-relay.md), which `bridge.desktop_relay_enabled` switches on its own:

- With `bridge.desktop_relay_enabled: false` as well, step 5e of `plexd up` builds neither the ingress manager nor the ACME manager, so no code path can bind a public TCP port. It logs `public ingress: opted out by bridge.ingress_enabled, no public listener is opened` at start.
- With the desktop relay on, which it is unless the key is `false`, step 5e builds both managers for the relay alone. The ingress manager serves no rule then, only the relay's [claim](#desktop-relay-claim): once a pull names the relay's host, the claim opens the relay's TLS port. When the TLS port is another one and the relay's `acme` settings pass `checkACMEDirectory`, the claim opens port 443 for the CA's challenge as well (see steps 3 and 4 of the [claim's plan](#desktop-relay-claim)). It logs `public ingress: opted out by bridge.ingress_enabled, no ingress rule is served, the desktop relay may open its TLS port` with `tls_port` at start.

On every other bridge in bridge mode, `plexd up` builds both managers, and a block whose `enabled` is `false` or absent opens no listener for a rule (see [IngressReconcileHandler](#ingressreconcilehandler)). An `acme` rule needs no local switch of its own.

Every bridge reports which of the two its configuration says with the [ingress status report](#ingress-status-report), `enabled` or `opted_out`, and the control plane answers a rule create or update on a bridge that reported `opted_out` with `409 bridge_ingress_opted_out`. The report never gates serving. plexd reads its configuration once per start, so a changed `bridge.ingress_enabled` takes effect, and is reported, with the next restart.

The control plane enables ingress by default, a bridge host opts out in its local configuration, and plexd keeps no compatibility path. Two consequences of an upgrade follow and are intended:

- A bridge that upgrades without `bridge.ingress_enabled` in its configuration starts serving the rules the control plane delivers. A host that must stay closed sets `bridge.ingress_enabled: false` before it upgrades, and `bridge.desktop_relay_enabled: false` for the desktop relay, which that key does not switch.
- A control plane older than [plexsphere/plexsphere#1090](https://github.com/plexsphere/plexsphere/pull/1090) sends blocks without `enabled`. plexd then opens no listener for a rule, as the contract states for a block without the member.

An upgrade also changes how a bridge serves a `udp` rule. plexd v0.35.0 and earlier decode no `protocol`: they serve a `udp` rule as a TCP listener on its port, report it `listening`, and lose every datagram, and of a `tcp` and a `udp` rule on one port number they hold only one. A bridge that served a `udp` rule as a TCP listener until now opens a UDP socket for it instead, and a `tcp` rule on the same port number keeps a TCP listener of its own. A control plane older than [plexsphere/plexsphere#1110](https://github.com/plexsphere/plexsphere/pull/1110) sends no `protocol`, and the bridge serves each of its rules as a `tcp` rule, as before.

An upgrade also changes how a bridge serves the rules with request conditions. plexd v0.35.0 decodes neither `conditions` nor `strip_path_prefix`. It serves a rule with conditions alone on its host as bytes, so every request for the host reaches that rule's target with its path unstripped, whatever the conditions say, and of several rules on one port and host it holds the first in the pull's order and refuses the others with `listener_conflict`. plexd keeps no compatibility path here either: after the upgrade, a rule with conditions that v0.35.0 served as bytes is served as HTTP, with `h2` and `http/1.1` offered in the handshake and each request routed by the rule's conditions, and the rules v0.35.0 refused with `listener_conflict` share their host.

| Field                | Type            | Default | Description                                      |
|----------------------|-----------------|---------|--------------------------------------------------|
| `IngressEnabled`     | `*bool`         | `true`  | `bridge.ingress_enabled`: the local switch for public ingress (nil = true). nil and `true` serve, `false` opts out and is reported as `opted_out`. `ApplyDefaults` leaves it nil, and `IngressOptedOut()` is true exactly when it is non-nil and `false` |
| `MaxIngressRules`    | `int`           | `20`    | `bridge.max_ingress_rules`: the most rules the bridge holds |
| `MaxIngressUDPFlows` | `int`           | `1024`  | `bridge.max_ingress_udp_flows`: the most flows one `udp` rule holds, a flow being the datagrams of one client address and port; `ApplyDefaults` turns 0 into 1024 (`DefaultMaxIngressUDPFlows`). See [Forwarding Datagrams](#forwarding-datagrams) |
| `IngressDialTimeout` | `time.Duration` | `10s`   | `bridge.ingress_dial_timeout`: the timeout for dialing a target |
| `ACMECacheDir`       | `string`        | `""`    | `bridge.acme_cache_dir`: the directory of the ACME account key and the certificates of `acme` rules; empty means `<data_dir>/acme` (see [The Cache Directory](acme-sni.md#the-cache-directory)) |
| `ACMEDirectoryURLs`  | `[]string`      | empty   | `bridge.acme_directory_urls`: the ACME directories the bridge accepts from the block's `acme` member; empty accepts any https directory |

Every reader of `IngressEnabled` outside `config.go` goes through `IngressOptedOut()`. `Validate` checks the ingress fields as follows:

| Field                | Rule                    | Error Message                                                               |
|----------------------|-------------------------|-----------------------------------------------------------------------------|
| `IngressEnabled`     | An explicit `true` requires `Enabled=true` | `bridge: config: ingress requires bridge mode to be enabled`                |
| `MaxIngressRules`    | Must be > 0 when `Enabled` is true and `IngressOptedOut()` is false | `bridge: config: MaxIngressRules must be positive when ingress is enabled`  |
| `MaxIngressUDPFlows` | Must be > 0 when `Enabled` is true and `IngressOptedOut()` is false | `bridge: config: MaxIngressUDPFlows must be positive when ingress is enabled` |
| `IngressDialTimeout` | Must be >= 1s when `Enabled` is true and `IngressOptedOut()` is false | `bridge: config: IngressDialTimeout must be at least 1s`                    |

An absent key and an explicit `false` are valid without `Enabled`, so a node outside bridge mode loads without the key. `ParseConfig` applies the defaults before anything validates, so only an explicit bad value fails: a bridge whose configuration never enabled ingress and carries `max_ingress_rules: -1`, `max_ingress_udp_flows: -1` or `ingress_dial_timeout: 500ms` fails `plexd up` with these messages until it corrects the value or sets `bridge.ingress_enabled: false`. A bridge that opts out serves no `udp` rule, so it opens no UDP socket of public ingress either, whatever `max_ingress_udp_flows` says.

`ACMEDirectoryURLs` is checked whether or not ingress is enabled: an entry that is not an absolute https URL fails with `bridge: config: acme_directory_urls: "<entry>" is not an absolute https URL`.

## Modes

| Mode | Behavior |
|---|---|
| `passthrough` | The bridge forwards the bytes unchanged, the TLS handshake included, so the target ends TLS |
| `terminate` | The bridge ends TLS with the certificate of the Secret `certificate_secret_name` names, in the version the secret inventory lists, and forwards plaintext to the target (see [Certificates from the Secret Store](#certificates-from-the-secret-store)): the bytes of the session for a rule without conditions, and each request of the host as HTTP/1.1 for rules with conditions (see [Routing a Request](#routing-a-request)) |
| `acme` | The bridge ends TLS with a certificate it obtains for `sni_host` at the block's `acme` directory, and forwards plaintext to the target as a `terminate` rule does (see [ACME and SNI Routing](acme-sni.md)) |

A `terminate` or `acme` rule needs `sni_host`, because the bridge picks the certificate by the server name. An `acme` rule names an exact host of at least two labels: TLS-ALPN-01 cannot prove a wildcard, and `autocert` refuses a name without a dot. A terminating host whose rule has no conditions offers no ALPN protocol, and one whose rules have conditions offers `h2` and `http/1.1` (see [TLS Termination](#tls-termination)). The bridge opens no TLS connection to the target.

Only a `terminate` or `acme` rule may carry request conditions: the bridge reads no request of a `passthrough` rule, which every `udp` rule is. A terminating rule without conditions holds its listen port and host alone. Rules with conditions share one listen port and host when they all name the same mode, on `terminate` the same `certificate_secret_name`, and the same client authorities, and no two have the same conditions: the bridge ends TLS once per connection, before it reads a request, so one host has one TLS configuration (see [The Listener Plan](#the-listener-plan)).

A held `terminate` or `acme` rule that cannot serve yet keeps its `(listen_port, sni_host)` slot: no rule takes its host but one that shares the host by its conditions, not even a wildcard `passthrough` rule that covers it, and its port keeps its listener. A `terminate` rule waits for its certificate, an `acme` rule with a reason is not served while the reason holds, and a rule whose `client_auth` bundle the bridge cannot build its authorities from is not served until a pull brings one it can (`client_ca_invalid`).

## The Listener Plan

```go
type acmeAvailability struct{ Reason, Detail string }

func planIngress(rules []api.IngressRule, maxRules int, acme acmeAvailability) ingressPlan
```

Before any check, `planIngress` sets an empty `protocol` to `tcp` on its copy of the rule, so every rule state and route carries `tcp` or `udp`. `Apply` keeps a route whose rule compares equal to the last one (`IngressRule.Equal`), so without this a control plane that starts to send the member would cut every established connection once. It also sets an empty list of header conditions to nil, since an empty list is no condition, as an absent one is. A rule without `targets` gets a list of one target made of `target_node_id`, `target_address` and `target_port`, and then every rule's three deprecated members are set from the first entry of `targets`. The two pull shapes of one rule therefore compare equal, and `Apply` keeps the rule's route when the control plane starts to send `targets`. The rule's state keeps whether the pull carried `targets`, in the unexported `reportsTargets`, which decides whether its report entry carries target entries (see [Rule Entries](#rule-entries)). It walks the rules in the order the pull lists them and gives each the first reason that applies:

| Order | Check | Reason | Detail |
| --- | --- | --- | --- |
| 1 | `id` is empty | `invalid_rule` | `id` |
| 2 | an earlier rule has the same `id` | `duplicate_id` | |
| 3 | `protocol` is neither `tcp` nor `udp`, compared with case, so `UDP` fails | `invalid_rule` | `protocol` |
| 4 | `mode` is none of the three modes, or a `udp` rule's `mode` is not `passthrough` | `invalid_rule` | `mode` |
| 5 | `listen_port` outside 1 to 65535 | `invalid_rule` | `listen_port` |
| 6 | `sni_host`, lowercased: not empty on a `udp` rule; longer than 253 bytes, an empty label, or a `*` anywhere but as the whole first label of at least two; empty on `terminate` or `acme`; or on `acme`, a host that starts with `*.` or has one label | `invalid_rule` | `sni_host` |
| 7 | `targets` holds more than 8 entries | `invalid_rule` | `targets` |
| 8 | an entry of `targets` whose `address` is not an IP address, or carries a port, brackets or a zone, or whose `port` is outside 1 to 65535; the first such entry in list order counts, and an entry's address is checked before its port | `invalid_rule` | `targets[i].address` or `targets[i].port`, `i` the entry's index counted from 0 |
| 9 | on `terminate`, `certificate_secret_name` is outside the Secret name grammar `^[a-z][a-z0-9_-]{0,62}$` (`api.ValidSecretName`) | `invalid_rule` | `certificate_secret_name` |
| 10 | the rule has conditions and its `mode` is `passthrough`, which every `udp` rule is | `invalid_rule` | `conditions` |
| 11 | `conditions.path_prefix` is neither empty nor `/`, and does not start with `/`, is longer than 1024 bytes, ends in `/`, or has a segment that is empty, is `.` or `..`, or holds a byte outside letters, digits and `- . _ ~ ! $ & ' ( ) * + , ; = : @` (`validPathPrefix`) | `invalid_rule` | `conditions.path_prefix` |
| 12 | `conditions.headers` holds more than 8 entries; a `name` that is not 1 to 64 characters of lowercase letters, digits and ``! # $ % & ' * + - . ^ _ ` \| ~``, that is `host`, or that an earlier entry carries; or a `value` that is not 1 to 256 bytes of 0x20 to 0x7E, or that starts or ends with a space (`validHeaderConditions`) | `invalid_rule` | `conditions.headers` |
| 13 | `strip_path_prefix` is set while `conditions.path_prefix` is empty or `/` | `invalid_rule` | `strip_path_prefix` |
| 14 | the rule carries `client_auth` and its `mode` is `passthrough`, which every `udp` rule is: the bridge ends no TLS of such a rule, so it cannot ask for a client certificate | `invalid_rule` | `client_auth` |
| 15 | a held rule of the same protocol holds the listener: for a `tcp` rule, a held `tcp` rule has the same port and the same host and the two may not share it (see below), or one of the two has no host; for a `udp` rule, a held `udp` rule has the same port | `listener_conflict` | slug of the held rule it conflicts with |
| 16 | `max_ingress_rules` rules are held already, of both protocols together | `max_rules` | |

A `tcp` rule whose port and host a held rule already holds may join the host. The first case that applies gives it `listener_conflict` instead:

| Case | Detail |
| --- | --- |
| the rule has no conditions, or the host's rules have none | slug of the host's first held rule |
| the rule names another `mode` than the host's rules, or on `terminate` another `certificate_secret_name` | slug of the host's first held rule |
| the rule names another set of client authorities than the host's first held rule: the two keys of their `clientAuthorities` differ (see below) | slug of the host's first held rule |
| a held rule of the host has the same conditions: the same path prefix, an empty one counting as `/`, and the same header conditions in any order (`conditionsKey`) | slug of that rule |

Any other rule joins the host and counts toward `max_ingress_rules` like every held rule. The table maps the host to an `ingressHost`, which holds one route for a rule without conditions and otherwise the routes of every rule that shares the host, with `http` set: the bridge reads each request of such a host. After the walk, `planIngress` sorts the routes of each host by precedence (`comparePrecedence`): the longer path prefix first, an empty one counting as `/`, then more header conditions, then the lower slug in byte order, then the lower id (see [Routing a Request](#routing-a-request)). The host's first route after the sort, its lead route, names the host's mode, Secret and client authorities and gives its served state: the rules of a host share them.

For a rule that passes checks 1 to 14, `planIngress` builds its client authorities from `client_auth` with `newClientAuthorities`, and a rule without the member gets none (see [Client Certificates](#client-certificates)). Their key names the set of authorities: for a bundle that builds, the lowercase hex SHA-256 fingerprints of the certificates' DER, sorted, repeats dropped, joined by a line feed; for one that does not, `invalid:` followed by the hex SHA-256 of the bundle's bytes. A rule without `client_auth` has the key `""`. Two bundles that hold the same certificates in another order, or with one repeated, therefore share a host, while a rule without `client_auth` never shares one with a rule that carries it. A held `terminate` or `acme` rule whose bundle does not build keeps its slot and its listener and is not served: its route reads `served` false, and its state reads `client_ca_invalid` with the failed check as Detail. That reason comes before the reasons of an `acme` rule below, and the certificate state of a `terminate` rule does not replace it. The rules of a host have equal keys, so they are served or not together.

A rule that passes check 16 is held. A `udp` rule is a `passthrough` rule, so check 9 never applies to it and a `certificate_secret_name` on it is ignored, as on every mode but `terminate`. Listener conflicts are per protocol: a `tcp` and a `udp` rule on one port number are both held, and a `udp` rule, which has no host, conflicts with the held `udp` rule of its port. After the walk, each held `acme` rule without `client_ca_invalid` gets the first reason that applies:

| Order | Check | Reason | Detail |
| --- | --- | --- | --- |
| 1 | the block has no `acme` member, or its `directory_url` is not an absolute https URL | `acme_directory_invalid` | the URL |
| 2 | `bridge.acme_directory_urls` is not empty and lists no entry equal to `directory_url` | `acme_directory_not_allowed` | the URL |
| 3 | the table of TCP port 443 has a plain rule, or routes the rule's host to a rule of another mode | `acme_challenge_port_taken` | slug of that rule |

The first two are the `acmeAvailability` that `Apply` computes once per block with `checkACMEDirectory` (see [The ACME Account](acme-sni.md#the-acme-account)), so they apply to every `acme` rule of the block alike. The third keeps a rule whose challenge connection from the CA would reach another rule (see [The Challenge on Port 443](acme-sni.md#the-challenge-on-port-443)). An `acme` rule with a reason keeps its slot and is not served.

Every port with a held `tcp` rule gets a routing table and a listener, also a port whose rules are all `terminate` or `acme` rules without a certificate yet: the set of listeners follows the rules alone, not the state of a fetch. A route is served when its rule is `passthrough`, when it is `terminate` without `client_ca_invalid`, and when it is `acme` without a reason. Every port with a held `udp` rule gets that rule's route, served, in the plan's `udp` map, and a UDP socket. The routing tables hold TCP ports only, so the ACME challenge logic on port 443 neither sees a `udp` rule on 443 nor is blocked by one. When at least one `acme` rule has no reason and TCP port 443 has no table, the plan adds an empty table for port 443, so that `Apply` opens the port for ACME challenges alone. The desktop relay's claim adds tables of its own after the rules are planned (see [Desktop Relay Claim](#desktop-relay-claim)). When a bind fails, the port's rules of that protocol read `listen_failed`, and an `acme` rule among them is left out of the ACME account (see [Applying the Block](#applying-the-block)). A failed bind of the challenge-only port 443 fails `Apply` like any other port's and is retried by the next one. That port holds no rule, so no rule reads `listen_failed` for it: the `acme` rules on other ports stay served, from the certificates the cache holds, and the CA cannot validate a new certificate until the bind succeeds.

A held `terminate` rule's state also follows its certificate, unless it reads `client_ca_invalid`: `RuleStates()` reports it served exactly while the manager holds a certificate for its Secret, and otherwise with `certificate_secret_not_listed`, `certificate_fetch_failed` or `certificate_invalid` and the Secret name as detail (see [Certificates from the Secret Store](#certificates-from-the-secret-store)).

The control plane refuses a rule set a bridge could not serve: a second rule on a listener another rule holds answers `409 bridge_port_conflict` unless the two share it by their request conditions, a `terminate` or `acme` rule without `sni_host` answers `400 ingress_rule_invalid`, a target list that is empty, holds more than 8 entries or names one node and port twice answers `400 ingress_rule_invalid`, and a `terminate` rule whose Secret the bridge Resource may not read answers `422 certificate_secret_not_readable`. Since [plexsphere/plexsphere#1110](https://github.com/plexsphere/plexsphere/pull/1110) it delivers a `udp` rule only as `passthrough`, without `sni_host` and `certificate_secret_name`, and lets a `tcp` and a `udp` rule share a port number. Since [plexsphere/plexsphere#1119](https://github.com/plexsphere/plexsphere/pull/1119) it delivers `conditions` only on a `terminate` or `acme` rule and within the grammar of checks 11 and 12, `strip_path_prefix` only with a path prefix other than `/`, and rules on one port and host only under the terms of the table above. Since [plexsphere/plexsphere#1121](https://github.com/plexsphere/plexsphere/pull/1121) it delivers `client_auth` only on a `terminate` or `acme` rule, with a `ca_bundle` of 1 to 8 `CERTIFICATE` blocks, each a CA certificate that parses and repeats no other, and the rules on one port and host only with the same set of authorities, whatever the order of their bundles, or with none. A rule the bridge skips is therefore a defect report, not a routine path. The bridge serves the rest of the block and logs `ingress rule not served` for the rule.

Checks 7 and 8 read `targets` after the normalization above, so a rule without `targets` is checked on the one entry its deprecated members make: a bad `target_address` reads `targets[0].address`, as does a rule with neither `targets` nor `target_address`, and a good address with a bad `target_port` reads `targets[0].port`. A target's `address` is checked for syntax only. The pull is the node's authenticated configuration, and the control plane resolves the address from the target node. plexd does not check that the targets of a rule are distinct: the control plane guarantees that no two name the same `node_id` and `port`.

The reasons are exported constants:

| Constant | Reason | Rule |
|---|---|---|
| `IngressReasonInvalid` | `invalid_rule` | Not held |
| `IngressReasonDuplicateID` | `duplicate_id` | Not held |
| `IngressReasonListenerConflict` | `listener_conflict` | Not held |
| `IngressReasonMaxRules` | `max_rules` | Not held |
| `IngressReasonListenFailed` | `listen_failed` | Held; its port did not bind for the rule's protocol |
| `IngressReasonACMEDirectoryInvalid` | `acme_directory_invalid` | A held `acme` rule |
| `IngressReasonACMEDirectoryNotAllowed` | `acme_directory_not_allowed` | A held `acme` rule |
| `IngressReasonACMEChallengePortTaken` | `acme_challenge_port_taken` | A held `acme` rule |
| `IngressReasonCertificateSecretNotListed` | `certificate_secret_not_listed` | A held `terminate` rule |
| `IngressReasonCertificateFetchFailed` | `certificate_fetch_failed` | A held `terminate` rule |
| `IngressReasonCertificateInvalid` | `certificate_invalid` | A held `terminate` rule |
| `IngressReasonClientCAInvalid` | `client_ca_invalid` | A held `terminate` or `acme` rule whose `client_auth` bundle does not build |

The challenge port is the unexported `const acmeChallengePort = 443`.

## Desktop Relay Claim

The [desktop relay](desktop-relay.md#the-relay-over-tls) serves TURN over TLS inside the ingress listener of its TLS port. It claims one host there, the relay host a pull names, and the manager hands each TLS client of that host to the relay once the bridge completed the handshake:

```go
type DesktopRelayClaim struct {
    Host   string           // the relay host, an exact DNS name of two labels or more, compared without case
    Port   int              // the TCP port the relay serves TURN over TLS on, 1 to 65535
    ACME   *api.IngressACME // the account settings when the block carries no acme member; nil without any
    Accept func(net.Conn)   // receives each handshaken connection to Host, on the connection's own goroutine
}

func (m *IngressManager) SetDesktopRelayClaim(c *DesktopRelayClaim) error
func (m *IngressManager) DesktopRelayTLS() (state, reason string)
func (m *IngressManager) DesktopRelayTLSChanged() <-chan struct{}
```

`SetDesktopRelayClaim` sets the claim, and nil ends it. It refuses a claim, and keeps the one before, for these defects:

| Defect | Error |
|---|---|
| A host that is empty, longer than an `sni_host` may be, has an empty label, holds a `*`, or has no dot; `autocert` refuses a name without a dot | `bridge: ingress: desktop relay host "<host>" is no exact DNS name of two labels or more` |
| A port outside 1 to 65535 | `bridge: ingress: desktop relay port <n> is not 1 to 65535` |
| No `Accept` | `bridge: ingress: desktop relay claim without Accept` |
| A manager that is not active, before `Setup` or after `Teardown` | `bridge: ingress: manager is not active`; a nil claim returns nil there |

A claim with the host, port and `acme` settings of the one before keeps its plan, takes the call's `Accept` and returns the bind error of the last plan. Any other claim is planned with the block of the last `Apply`, as every `Apply` plans the claim with its block, by `planDesktopRelay`:

1. When a `tcp` rule without `sni_host` holds the claim's port, that rule routes every connection before a ClientHello is read, so the claim cannot share the port: the plan reads `bind_failed` and adds nothing.
2. Otherwise the table of the claim's port, a new one when no rule holds the port, carries the relay host and `Accept`, so the port opens whatever the account can do.
3. When the relay's `acme` settings fail `checkACMEDirectory`, its reason is the claim's, `acme_directory_invalid` or `acme_directory_not_allowed`, the account does not order the host's certificate, and the plan ends there. The settings are the block's `acme` member when it has one, and the claim's otherwise; without either the reason is `acme_directory_invalid`.
4. A claim on port 443 is done. For a claim on another port, the CA still proves the host on port 443 (TLS-ALPN-01): when a `tcp` rule without `sni_host` holds port 443, the claim reads `acme_challenge_port_taken`. Otherwise the table of port 443, a new one when no rule holds the port, carries the relay host without `Accept`, for the challenge alone.

The ports bind as a rule's ports do. A failed bind of the claim's port reads `bind_failed`, and the account does not order the host's certificate. A failed bind of port 443 for the challenge reads no `bind_failed`: the relay orders all the same, and the CA cannot validate the host until the bind succeeds. Each failure is logged as every listen failure is (`bridge: ingress: listen failed`), and `SetDesktopRelayClaim` returns the bind errors of the ports the claim needs. The claim stays set, and the next `Apply` binds again. Between two `Apply` calls, a changed claim does not bind a port whose bind failed in the last plan, a rule's or the claim's: the port keeps its failure and its error, without another bind or log line, until the next `Apply`. So one reconcile cycle, whose `Apply` runs before the relay's handler, logs each failure once. A claim that may order joins the ACME account as a driven host: the account admits it, but the relay orders its certificate on a schedule of its own (see [Driven Hosts](acme-sni.md#driven-hosts)). A changed claim takes an old host the account held out of it, so `Configure` builds a new `autocert.Manager` (see [Configure](acme-sni.md#configure)), and nil closes the ports no rule holds.

On a port whose table carries the relay host, `serveConn` matches a ClientHello's server name against the relay host, without case, ahead of every exact and wildcard host of the port's rules:

- On port 443, a hello whose ALPN list is exactly `["acme-tls/1"]` for a host the account holds is answered as an ACME challenge (see [ACME Challenges](#acme-challenges)).
- On the claim's port, every other hello of the relay host is the relay's. Before the account issued the host's certificate, the connection is closed with `no_certificate`. Otherwise the bridge completes the handshake within the 10 s of `ingressHandshakeTimeout`, with the certificate the relay's order obtained, an ECDSA P-256 certificate, with `MinVersion: tls.VersionTLS12` and no ALPN protocol, so a TURN client that offers `stun.turn` or nothing completes it. A client that cannot use an ECDSA certificate fails the handshake and is closed with `tls_handshake_failed`. Neither case asks `autocert` with the client's hello, so no client makes the account order. After the handshake the connection leaves the connection count of the ingress status and belongs to `Accept`: neither a route nor `Teardown` closes it.
- On port 443 of a claim on another port, a hello of the relay host that is no challenge goes to the port's rules like any other connection.

`DesktopRelayTLS` returns what the relay reports as its TLS state (see [Desktop Relay Status Report](desktop-relay.md#desktop-relay-status-report)):

| State | Reason | When |
|---|---|---|
| empty | empty | No claim is set |
| `bind_failed` | empty | A `tcp` rule without `sni_host` holds the claim's port, or the port has no listener |
| `certificate_not_ready` | `acme_directory_invalid`, `acme_directory_not_allowed` or `acme_challenge_port_taken` | The plan's reason |
| `serving` | empty | `ACMEManager.Issued` is true for the host |
| `certificate_not_ready` | `acme_not_issued` | Otherwise |

`DesktopRelayTLSChanged` returns a channel of capacity 1 that the manager signals, without blocking, at the end of every `Apply`, of every `SetDesktopRelayClaim` that planned the claim, and of `Teardown`, and when the ACME account reports a change of its issued hosts. Several signals collapse into one, and the reader reads `DesktopRelayTLS` again.

On a bridge with `bridge.ingress_enabled: false` and the desktop relay on, `plexd up` builds the manager for the claim alone, and its unexported `rulesOff` is set. `Setup` then logs `ingress manager started for the desktop relay alone` at Debug, and `Teardown` logs `ingress manager stopped` at Debug. `Apply` serves nothing: it logs `ingress: bridge.ingress_enabled is false, the block is not served` at Debug with `rules` and returns nil, and `plexd up` hands such a manager to no ingress handler, so that does not happen there. `IngressStatus` and `RuleReports` return nil, as for a manager that is not active, so the [ingress status report](#ingress-status-report) stays `opted_out`. With no `Apply` to bind again, a `SetDesktopRelayClaim` with the same claim plans it again while its last bind failed, and a changed claim binds every port it needs.

## Certificates from the Secret Store

A `terminate` rule's certificate is the value of the Secret its `certificate_secret_name` names, in the version the pull's `secrets` block lists. The block is the node's secret inventory: the name and version of every Secret the node may read (see [GET /v1/nodes/{node_id}/state](../core/api-endpoints.md#get-v1-nodes-node-id-state)). The bridge fetches the value with the node's own credential and opens it under the node secret key, the way the [edge PSK store](../networking/wireguard.md#edge-psks) fetches.

```go
// CertificateSecretFetcher reads the value of one version of a Secret the
// node may read: the PEM document of a terminate rule's certificate.
type CertificateSecretFetcher interface {
    FetchCertificateSecret(ctx context.Context, name string, version int) ([]byte, error)
}

// SyncSecretInventory takes the secret inventory of a pull and loads, replaces
// or drops the certificates of the held terminate rules.
func (m *IngressManager) SyncSecretInventory(ctx context.Context, inventory []api.NodeStateSecret)
```

The manager keeps the inventory as a map from name to version, filtered as the node API's [secret index](../core/nodeapi.md#secretindexdispatchhandler) filters it: the first entry of a name counts, and a name outside the grammar or a version below 1 counts as not listed. It holds no inventory until the first `SyncSecretInventory`. It keeps one entry per Secret name a held `terminate` rule names: the loaded certificate with its version, and for the last failure the version, the reason, the attempt count and the time of the next attempt.

The unexported `loadCertificates` runs at the end of every `SyncSecretInventory` and every `Apply`, and applies these rules per name:

| Inventory | Entry | Outcome |
| --- | --- | --- |
| does not list the name (or no inventory yet) | no certificate | reason `certificate_secret_not_listed`; no fetch |
| does not list the name | a certificate | the certificate is dropped, the connections of every rule naming it are closed, the client connections of a host whose rules have conditions included, `ingress certificate dropped` is logged |
| lists version v | a certificate of version v | nothing |
| lists version v | none, or another version | fetch v, unless v failed as invalid, or failed to fetch and the next attempt is not due |

Both callers run on the reconcile goroutine, one cycle at a time, so two loads never overlap. The fetch itself runs outside the manager's lock, which guards the entries against the connections that read a rule's certificate and against status readers. `SyncSecretInventory` does nothing while the manager is not active.

The value is one PEM document (RFC 7468): the certificate chain, leaf first, as `CERTIFICATE` blocks, and one private key block. The bridge parses it with `tls.X509KeyPair(pem, pem)`, which reads the `CERTIFICATE` blocks as the chain and the first private key block as the key, and refuses a key that does not match the leaf. On success the entry holds the new certificate and `ingress certificate loaded` is logged. A failure keeps the rule's slot:

| Failure | Reason | Next attempt |
|---|---|---|
| The fetch fails | `certificate_fetch_failed` | After 5 s, doubling with each further failure to at most 60 s (5 s, 10 s, 20 s, 40 s, 60 s), or after the `Retry-After` of the response (`APIError.RetryAfter`) when that is longer. The first pull or `Apply` that finds the attempt due tries again |
| The value does not parse | `certificate_invalid` | None for this version: the bridge fetches again once the inventory lists another version, or after a restart |

In both cases a certificate the entry already holds keeps serving, and the rule stays served with it: a rotation that fails never takes a working certificate away. `ingress certificate not loaded` names the version that failed and the `serving_version`, and is logged once per Secret, version and reason. A `403` for a listed name is a fetch failure like any other, so the bridge retries it on the schedule above; only an inventory that leaves the name out drops the certificate.

A new version replaces the certificate and closes nothing: an established connection keeps its session, and the next handshake gets the new certificate. An inventory that stops listing a name drops its certificate and closes the established connections of every rule that names the Secret, while the other rules of the port keep theirs and the listener stays open. A rule's connections are closed by cancelling its route and storing a copy of the port's table with a fresh route for the rule (`renewRoutesLocked`). A fresh route of a rule with conditions gets a fresh proxy, so the rule's target connections close and its requests in flight are aborted, and a host whose rules have conditions gets a fresh context, so its client connections close too. The rules of a host name one Secret, so all of its routes are renewed together. An entry that no held rule names any more is deleted, so a rule that names the Secret again fetches it again.

When the leaf of a loaded certificate does not cover a rule's host (`x509.Certificate.VerifyHostname`, with `x` in place of the `*` of a wildcard host), the bridge logs `ingress certificate does not cover the rule's host` and serves the certificate anyway: the control plane checks no coverage, and the client reports the mismatch itself. plexd checks neither expiry, chain nor key strength.

Certificates and their keys live in memory only. Nothing writes a certificate Secret's value to disk, a restart fetches every certificate again, and `Teardown` forgets the inventory and every certificate. No log line and no error carries a Secret's value.

`cmd/plexd/cmd/node_secrets.go` implements `CertificateSecretFetcher` with `nodeSecretFetcher`, over `ControlPlane.FetchSecret` and `nodeapi.DecryptSecret`. The same fetcher reads the join key of a `tailscale` or `netbird` user access provider and the key of a site-to-site tunnel through `FetchSecretValue`, which delegates to `FetchCertificateSecret` (see [VPN Providers](vpn-providers.md#the-join-key) and [Tunnel Providers](tunnel-providers.md#the-key)):

```go
type nodeSecretFetcher struct {
    client nodeapi.SecretFetcher
    nodeID string
    nsk    []byte
}
```

| Case | Error |
|---|---|
| `FetchSecret` fails | `fetch secret "<name>" version <v>: <error>`, wrapping the error, such as `api.ErrForbidden` or an `*api.APIError` |
| The envelope holds another version | `fetch secret "<name>": asked for version <v>, got <w>` |
| The envelope does not open under the NSK | `decrypt secret "<name>" version <v>: <error>` |

## Routing a Connection

The accept loop of a port loads the port's routing table for each connection:

- **A plain port.** The rule without `sni_host` takes every connection. The bridge reads nothing and dials one of the rule's targets, so a protocol whose server speaks first, such as SSH or SMTP, works as well as TLS.
- **An SNI port.** `peekClientHello` reads the TLS ClientHello without answering it: `crypto/tls` parses it, so a hello that spans several reads or records, or that orders the server name behind a large key share, is read in full. The peek reads at most 16 KiB and waits at most 5 s, and returns the server name and the ALPN protocols the client offers. On a port whose table carries the desktop relay's host, that host is matched first: on port 443 its challenge is answered, and on the claim's own port every other client of the host goes to the relay. On port 443 of a claim on another port, a client of the host that is no challenge is matched against the port's rules like any other name (see [Desktop Relay Claim](#desktop-relay-claim)). The server name is compared with the rules' hosts case-insensitively. An exact host wins over a wildcard, and `*.example.com` matches exactly one label in place of the `*`: it matches `a.example.com` and neither `example.com` nor `a.b.example.com`. The name selects one host, an `ingressHost`, whose lead route gives the mode, the Secret, the client authorities and the served state of all its rules. On port 443 a hello that offers only `acme-tls/1`, for a name the ACME account holds, is then answered as an ACME challenge when no host matched or the matched host's rules are `acme` rules, without a client certificate request (see [ACME Challenges](#acme-challenges)); any other connection goes by the mode of its host's rules. A `passthrough` rule dials one of its targets and replays the bytes it peeked to it first. A `terminate` or `acme` rule ends TLS at the bridge (see [TLS Termination](#tls-termination)), and on a rule with `client_auth` admits only a client with a certificate of one of the rule's authorities (see [Client Certificates](#client-certificates)). On a host whose rules have conditions, the bridge then reads each request and picks one of the host's rules for it (see [Routing a Request](#routing-a-request)).

A connection that matches no served rule is closed without a byte from any target and logged at Debug, with one of these reasons:

| Reason | Cause |
|---|---|
| `no_client_hello` | The client sent no ClientHello within 5 s or 16 KiB, closed the connection, or sent bytes that are not TLS |
| `no_server_name` | The ClientHello carries no server name |
| `no_matching_rule` | No rule's host matches the server name |
| `rule_not_served` | The matching host's rules are `acme` rules with a reason, or rules whose `client_auth` bundle does not build (`client_ca_invalid`) |
| `no_certificate` | The matching host's rules are `terminate` rules whose certificate is not loaded, or the host is the desktop relay's and the ACME account has not issued its certificate |
| `tls_handshake_failed` | The TLS handshake of a `terminate` or `acme` rule, or of the desktop relay's host, failed, or did not complete within 10 s, and the failure refused no client of a rule with `client_auth`. For an `acme` rule the 10 s include the wait for a certificate that is still being issued |

The `no_certificate` of this table means that the bridge has not loaded the certificate of a `terminate` rule, or holds none for the relay's host. A client that a rule with `client_auth` refuses, for a certificate of its own that is missing or fails its verification, is closed in the handshake without a byte from any target as well, and logged at Debug as `ingress client refused` with a refusal reason of its own (see [Client Certificates](#client-certificates)).

The level is Debug because a public port draws scanners: a line per connection at Warn would let any client fill the log and the log forwarder.

For a plain port, a `passthrough` rule and a terminating host whose rule has no conditions, each connection is a unit of the rule (see [Several Targets](#several-targets)). `dialUnit` picks the rule's targets in round-robin order and dials each pick with `ingress_dial_timeout` until one takes the connection, and the bridge copies both ways, the plaintext of a terminated session included, until one side ends or the rule is removed or changed. Each failed dial logs `bridge: ingress: dial target failed` with the dialled `target` and the dial's `reason`, takes that target out, and moves the connection to the next pick. When no target takes the connection, the bridge closes the client connection. `dialUnit` stops without a further dial once the rule's route is cancelled. A host whose rules have conditions dials when a request needs a new target connection, and answers a request that no target takes with `502` or `504` on a client connection that stays open (see [Forwarding a Request](#forwarding-a-request)).

Right after each dial, the manager records its outcome on the target it dialled, with the time on its clock, in the rule's `ingressBalancer` (see [The Balancer](#the-balancer)). The balancer also records how the rule's last unit ended: `succeeded` when a target took it, and `failed` with the reason of the last target dialled for it when none did. The ingress status report reads the unit as the rule's `dial` and each target's record as that target's entry (see [Rule Entries](#rule-entries)). The dials of a rule with conditions and the sends of a `udp` rule are recorded the same way. A dial whose route was cancelled meanwhile, because the rule changed or was removed or the manager stopped, records nothing and takes no target out, and its error, `context.Canceled` or a failure of a target the rule no longer names, is not classified. `recordDial` names a failed dial's reason before it takes the balancer's lock, and neither it nor `recordUnitFailed` takes the manager's lock. `Apply` drops the balancers of rules it no longer holds and `Teardown` drops them all, so the manager holds at most `bridge.max_ingress_rules` balancers of at most 8 targets each. A dial costs one lock of the balancer more for its record.

### TLS Termination

For a `terminate` or `acme` rule the bridge completes the TLS handshake itself, with `tls.Server` over a connection that replays the ClientHello it peeked first. Its `tls.Config` has `MinVersion: tls.VersionTLS12` and either `Certificates` holding the loaded certificate of the host's Secret (`terminate`) or `GetCertificate: boundedGetCertificate(m.acme.GetCertificate)` (`acme`). On a host whose rules carry `client_auth`, it also asks for a client certificate (see [Client Certificates](#client-certificates)). A `terminate` host without a loaded certificate closes the connection with `no_certificate` before any handshake.

The host decides the ALPN protocols and what follows the handshake:

| Host | `NextProtos` | Connection `tls.Server` wraps | After the handshake |
| --- | --- | --- | --- |
| Its rule has no conditions | none | `newPeekConn(conn, peeked)` | The bridge dials one of the rule's targets and copies the plaintext both ways |
| Its rules have conditions | `[]string{"h2", "http/1.1"}` | an `ingressHTTPConn` around `newPeekConn(conn, peeked)` | `serveConn` hands the `*tls.Conn` to the manager's HTTP server and returns without closing it (see [Routing a Request](#routing-a-request)) |

A host without conditions offers no ALPN protocol. The bridge copies the plaintext to the target, and a negotiated `h2` would hand the target HTTP/2 frames it did not ask for. A client that offers `h2` and `http/1.1` completes the handshake, and no protocol is negotiated. A host with conditions offers `h2` and `http/1.1`, in that order of preference, because the bridge reads the requests itself and speaks HTTP/1.1 to the target whatever the client negotiated. A client that offers no ALPN protocol speaks HTTP/1.1, and one that offers ALPN protocols but neither of the two fails the handshake (`tls_handshake_failed`). The HTTP server receives the `*tls.Conn` itself: `net/http` serves HTTP/2 only on a `*tls.Conn`, not on a type that wraps one.

The handshake is bounded by 10 s: the package constant `ingressHandshakeTimeout`, which the manager holds in its unexported field `handshakeTimeout` so that a test can shorten it. The bound covers the whole handshake, and for an `acme` rule also the wait for a certificate that is still being issued. A client that sends a ClientHello and then stays silent is closed with `tls_handshake_failed` when the bound ends. So is a client of an `acme` host whose certificate is not ready within the bound; `autocert` finishes the issuance in the background, and a later handshake gets the certificate (see [Obtaining a Certificate](acme-sni.md#obtaining-a-certificate)). The bound ends with the handshake: the plaintext copy that follows has no deadline, and on a host whose rules have conditions the bounds of the HTTP server take over (see [Limits](#limits)).

### Client Certificates

A `terminate` or `acme` rule whose pull entry carries `client_auth` admits only a client whose certificate chains to one of the rule's client authorities, the CA certificates of its `ca_bundle`. The section `### Client certificates` of the agent contract defines the requirement. A rule without the member is served as before. `ingress_client_auth.go` holds what the handshake, the plan and the report share.

`serveConn` builds the handshake's `tls.Config` per connection, as [TLS Termination](#tls-termination) describes. When the host's lead route has client authorities, it hands the config and their pool to `requireClientCertificate`. The rules of a host name the same authorities (see [The Listener Plan](#the-listener-plan)), so the lead route's authorities decide the handshake:

```go
func requireClientCertificate(cfg *tls.Config, pool *x509.CertPool) (presented *bool)
```

| Setting | Effect |
| --- | --- |
| `ClientAuth: tls.VerifyClientCertIfGiven` | The bridge asks the client for a certificate, and `crypto/tls` verifies a certificate the client presents |
| `ClientCAs` set to the pool | Every certificate of the bundle is a trust anchor. The certificate request names their subjects |
| `VerifyConnection` | Refuses a client that presented no certificate with `errNoClientCertificate` (`bridge: ingress: the client presented no certificate`), and otherwise sets `presented` |

`tls.RequireAndVerifyClientCert` is not used: its error for a missing certificate has no type, and the bridge reads every refusal reason from an error type. `crypto/tls` verifies a presented chain before it calls `VerifyConnection`: against the pool as the roots, with the certificates the client sent after its leaf as the intermediates, at the current time, and for the usage `x509.ExtKeyUsageClientAuth`. The leaf, every intermediate and the authority must be inside their validity periods. A leaf without an extended key usage extension is admitted, because `crypto/x509` reads an absent extension as every usage. The bridge checks no revocation, neither CRL nor OCSP, and no subject or name of the client's certificate: the contract asks for trust in the rule's authorities only.

A client may choose its certificate by the subjects of the certificate request. A Go client that sets `tls.Config.Certificates` sends none when no certificate of its chains names one of them as its issuer, and its refusal then reads `no_certificate`, not `unknown_authority`. In TLS 1.3 the client completes its side of the handshake before the bridge has verified its certificate, so a refused client learns of the refusal from the bridge's alert on its first read. In TLS 1.2 its handshake fails.

The bridge builds one `tls.Config` per connection, each with session ticket keys of its own, so no handshake resumes a session, and every connection the bridge admits has passed a full verification.

When the handshake of a host with client authorities fails, `handshakeFailed` asks `clientRefusalReason(err, presented)` for the reason, `presented` being whether the client presented a chain that verified. The first row that applies decides:

| Handshake error | Reason |
| --- | --- |
| `errNoClientCertificate`: the client presented no certificate | `no_certificate` |
| a `*tls.CertificateVerificationError` that wraps `x509.UnknownAuthorityError`: the certificate chains to no authority of the rule, also when the client did not send the intermediate the chain needs | `unknown_authority` |
| a `*tls.CertificateVerificationError` that wraps `x509.CertificateInvalidError` with the reason `x509.Expired`: the leaf, an intermediate or the authority has expired or is not valid yet | `certificate_expired` |
| any other `*tls.CertificateVerificationError`, such as `x509.IncompatibleUsage` for a leaf whose extended key usage leaves out client authentication | `certificate_invalid` |
| any other error while `presented` is true, such as `tls: invalid signature by the client certificate` from a client without the certificate's key, or a TLS 1.3 client that stalls after its certificate | `certificate_invalid` |
| any other error | none: no refusal, and the connection closes with `tls_handshake_failed`, as on a rule without `client_auth` |

The four reasons are the exported constants `IngressRefusalNoCertificate`, `IngressRefusalUnknownAuthority`, `IngressRefusalCertificateExpired` and `IngressRefusalCertificateInvalid`.

A client that sends its ClientHello and nothing more is therefore closed with `tls_handshake_failed` when the handshake bound ends, and records no refusal. So is a client whose certificate message `crypto/tls` refuses before the chain check, for a certificate that does not parse, an RSA key above 8192 bits or a key type it does not support, and a TLS 1.2 client that stalls between its certificate and the message after it: in TLS 1.2 `crypto/tls` calls `VerifyConnection`, which sets `presented`, only once that message arrived. A refused client reaches no target: the bridge ends the handshake and dials nothing. It records the refusal and logs the Debug line `ingress client refused` with `listen_port`, `remote`, `server_name`, the `rule_id` and `slug` of the host's lead route, and `reason`. For a chain that failed its verification, a `*tls.CertificateVerificationError`, the line also carries the `issuer`, the `not_after` and the `fingerprint_sha256`, the lowercase hex SHA-256 of the DER, of the client's leaf. It never carries the certificate's subject, which can name a person. A self-signed leaf names itself as its issuer, so its line carries that name as `issuer`. The level is Debug, as for every closed connection, because a public port draws scanners. The refusal has a message of its own because `ingress connection closed` already carries a `no_certificate` with another meaning: the bridge has not loaded a `terminate` rule's certificate (see [Routing a Connection](#routing-a-connection)).

Each held rule with `client_auth` has a refusal record, a `clientRefusals` with a lock of its own: the time of the last refusal per reason, so at most four entries. A refusal is recorded on every rule of the host, because the bridge refuses before it reads a request and cannot tell the host's rules apart. The [ingress status report](#rule-entries) carries the record as the rule's `client_refusals`. A refusal does not signal `ReportChanged`: it rides the reporter's next report, at the latest the next tick (see [Reporter](#reporter)). The record clears when:

- an `Apply` brings another `ca_bundle` text for the rule: the record belongs to the bundle text it was made for, and `Apply` gives the rule an empty one. An `Apply` that keeps the text keeps the record, whatever other member of the rule changed;
- the rule leaves the block, is held no more, or loses its `client_auth`: `Apply` keeps records for the held rules with `client_auth` only;
- `Teardown` runs, which forgets every record;
- plexd restarts: the records live in memory only.

A route that a dropped certificate renews (`renewRoutesLocked`) keeps its client authorities and its record.

`newClientAuthorities` builds the authorities of a rule's `client_auth`, and returns nil for a rule without one. The bundle builds when every check below holds. They run in this order, checks 5 to 7 on block 1, then on block 2, and so on, and the first that fails is the defect, which the rule's state carries as Detail:

| Order | Check | Defect |
| --- | --- | --- |
| 1 | the bundle is not empty after trimming white space | `empty` |
| 2 | the count of `-----BEGIN ` markers equals the count of blocks `encoding/pem` decodes, which catches a truncated block that `pem.Decode` skips | `a PEM block does not decode` |
| 3 | it holds a block | `no PEM block` |
| 4 | it holds at most 8 blocks (`maxClientAuthorities`) | `more than 8 certificates` |
| 5 | block N, counted from 1, is of type `CERTIFICATE` | `block N is not a CERTIFICATE` |
| 6 | the block parses with `x509.ParseCertificate` | `certificate N does not parse` |
| 7 | the certificate is a CA certificate: `BasicConstraintsValid` and `IsCA` | `certificate N is not a CA certificate` |

A bundle such as `x` or `not a certificate` holds no `-----BEGIN ` marker and decodes to no block, so it reads `no PEM block`. No defect holds a byte of the bundle. An expired authority, one whose validity starts later and a repeated certificate are accepted: the contract keeps an authority that expires after the write on the rule, and a client under an expired authority is refused with `certificate_expired`.

The bridge fails closed. `client_auth` on a `passthrough` rule, `tcp` or `udp`, reads `invalid_rule` with the detail `client_auth` (see [The Listener Plan](#the-listener-plan)). A held `terminate` or `acme` rule whose bundle does not build keeps its listener slot and serves no client: it reads `client_ca_invalid` with the defect as detail, and the Warn `ingress rule not served` names both. A present member with an empty bundle, `{}` included, is such a bundle, never a rule without the requirement. `serveConn` closes a connection to the rule's host with `rule_not_served` before any handshake, `serveHTTP` aborts a request of a host that is no longer served, and `Apply` adds no host to the ACME account for such an `acme` rule. The report reads `certificate` `not_ready` with `client_ca_invalid`, and `client_auth_enforced` `true`, since the rule serves no client (see [Rule Entries](#rule-entries)).

The TLS-ALPN-01 challenge for the host of an `acme` rule is answered before the rule's handshake, with a `tls.Config` of its own that sets no `ClientAuth`, so the CA's validation gets no certificate request (see [ACME Challenges](#acme-challenges)).

Adding `client_auth`, removing it and any change of `ca_bundle`, a reordered bundle included, make the rule a changed rule: `IngressRule.Equal` follows the `ClientAuth` pointer and compares two bundles by their text. The rule's route gets a new context, so its connections close, as for every other changed member, and when the rule is the lead rule of a host with conditions, the host gets a new context too (`sameTermination` compares the lead rules), so its client connections close. The rules of a host name the same authorities, so a bundle of another rule of the host that changes only its text, such as its order, ends that rule's route, its requests in flight and its target connections, while the host keeps its client connections. The listener is not rebound. A removed authority therefore takes effect at once, also on the connections it admitted, and a rotation of the authorities interrupts the rule's clients once per update (see [Applying the Block](#applying-the-block)). A changed bundle applies to every handshake from then on.

A client connection of a host whose rules have conditions keeps the key of the client authorities its handshake verified the client against, and `serveHTTP` aborts each of its requests that the current table routes to a host whose authorities differ. An `Apply` can do that without closing the connection: it can give the connection's server name an exact host with `client_auth` beside the wildcard host the handshake ran under, which keeps its client connections.

On a host whose rules have conditions, each forwarded request carries `X-Forwarded-Client-Cert` with the fingerprint and the subject of the client's verified certificate (see [Forwarding a Request](#forwarding-a-request)). A rule without conditions forwards a byte stream and tells its target nothing about the client.

plexd v0.35.0 and v0.36.0 decode no `client_auth`. The member passes unread: the bridge asks for no client certificate and admits every client of the rule, and its report carries no `client_auth_enforced`, so the control plane reads such a rule, once it listens, as `client_auth_not_enforced`. v0.34.0 serves no `terminate` or `acme` rule and sends no report, so its rules read `not_reported`.

### ACME Challenges

On port 443, a ClientHello whose ALPN list is exactly `["acme-tls/1"]` and whose server name `ACMEManager.HasHost` knows is a TLS-ALPN-01 challenge when the port's table has no route for the name or routes it to an `acme` rule. The bridge answers it with a `tls.Config` of its own, `GetCertificate: m.acme.GetCertificate`, `NextProtos: []string{acme.ALPNProto}` and `MinVersion: tls.VersionTLS12`, within the same 10 s bound, logs `ingress acme challenge answered` at Debug and closes the connection. No target is dialed. The challenge's `tls.Config` sets no `ClientAuth`, and `serveConn` answers the challenge before it reaches the rule's handshake, so the CA's validation for the host of an `acme` rule with `client_auth` gets no certificate request (see [Client Certificates](#client-certificates)). The same hello for the host of a `passthrough` rule is forwarded like any other connection, so a target that runs its own ACME client keeps working. The desktop relay's host is the exception: its challenge is answered ahead of every rule of port 443, also of a `passthrough` rule for the same name (see [Desktop Relay Claim](#desktop-relay-claim)). See [The Challenge on Port 443](acme-sni.md#the-challenge-on-port-443).

## Several Targets

A rule names one to eight targets in `targets`, each a target node's `node_id`, its mesh `address` and a `port` on it, so that a service stays published while one of its instances is down. A rule without `targets`, as a control plane older than [plexsphere/plexsphere#1120](https://github.com/plexsphere/plexsphere/pull/1120) sends it, has one target, the one its deprecated members name (see [The Listener Plan](#the-listener-plan)). The section `### Several targets` of the agent contract states eight rules, and the bridge applies them:

1. The bridge forwards each unit of a rule to one target: a connection for a rule that forwards bytes, a request for a rule with request conditions, and a client flow, the datagrams of one source address and port, for a `udp` rule.
2. Round robin: the bridge takes the targets in the order of `targets`, starting after the target the rule's previous unit went to, and dials the first one that is in.
3. A failed dial takes that target out, and the bridge dials the next target for the same unit, each target at most once. When no target takes the unit, the bridge ends it as it ends one whose single target fails.
4. A target that is out is passed over for 30 seconds from its failed dial and is in again after that; the next unit whose turn it is dials it.
5. While every target of a rule is out, the bridge dials them as if all were in. A rule with one target therefore dials its target for every unit, as every rule did before `targets`.
6. The bridge dials a target only for a client. It sends nothing to test one.
7. Every dial is mesh traffic under the compiled policy. A dial the policy blocks fails with `policy_denied` and takes the target out like any other failed dial. A rule grants no allow.
8. The round-robin position and which targets are out live in the bridge's memory, per rule. A restart, and a pull that changes the rule's `targets`, start the rule with every target in.

The 30 seconds, `ingressTargetHoldOut`, and the bound of eight targets, `maxIngressTargets`, are fixed values of the contract and have no configuration key. A rule names no distribution other than round robin, and a target carries no weight.

| Unit | Rules | Placed on a target by | When no target takes it |
| --- | --- | --- | --- |
| A connection | A plain port, a `passthrough` rule, and a terminating host whose rule has no conditions | `dialUnit`, once per connection (see [Routing a Connection](#routing-a-connection)) | The bridge closes the client connection |
| A request | The rules with request conditions | `ingressFailoverTransport`, once per request (see [Forwarding a Request](#forwarding-a-request)) | The bridge answers `504` when the last dial timed out and `502` otherwise, and the client connection stays open |
| A client flow | A `udp` rule | `placeUDPFlow`, when the client's first datagram opens the flow and when a failed send moves it (see [Forwarding Datagrams](#forwarding-datagrams)) | The bridge drops the datagram and keeps one flow of the client open |

Only a failed dial moves a unit to the next target. A target that accepts a connection and then closes it, or answers a request with `5xx`, keeps the unit: bytes of the client may have reached it. The bridge moves no unit after its dial succeeded, and it closes no connection or flow a target already holds when the target goes out: it learns a target's state from dials alone.

### The Balancer

Each held rule has one `ingressBalancer` (`ingress_balance.go`), which the paths of connections, requests and datagrams use alike. It holds the rule's targets in the order of `targets`, the round-robin position, each target's hold-out and last dial, and how the rule's last unit ended. Its lock guards these alone, so a pick or a record takes no manager lock. Every pick and every record takes the time from the manager's clock.

`pick` takes the targets the unit has tried, one bit per target index. It walks the targets from the one after the last pick, wrapping, and returns the first one the unit has not tried that is in. When no untried target is in, it returns the first untried one in the same order, and once the unit has tried every target it returns none. Every pick moves the position to the target it returns, so concurrent units spread over the targets, and one unit after the other starts after the target the unit before it went to.

`dialled` stores the outcome of a dial on its target. A failure takes the target out until 30 s after the dial, and a failure during the hold-out starts the 30 s again. A success brings the target in at once and records the rule's unit as `succeeded`. The contract ends a hold-out by time. A dial to a target that is out happens only while every target is out, and without this every second client of a rule whose first target answers again would still dial a target that is down first. `unitFailed` records the rule's unit as `failed` when no target took it. Both report whether an outcome or a reason changed, and a change signals `ReportChanged`. `otherIn` tells a `udp` flow whether the rule has another target that is in.

`Apply` hands a rule the balancer it had after the last `Apply` whenever the two `targets` lists are equal, in order, whether or not the rule's other members changed and also when the rule's port did not bind in that `Apply`: a changed `sni_host` gives the rule a new route and keeps its round-robin position, hold-outs and dial records. An `Apply` that adds, removes or reorders a target gives the rule a new balancer, with every target in and the rule and every target reading `none`. A rule with one target keeps the behavior from before `targets`: a rule whose target changed reads `none`. A route that a dropped certificate renews (`renewRoutesLocked`) keeps its balancer, `Teardown` drops every balancer, and a restart starts every rule with every target in.

### Waiting for a Target

`bridge.ingress_dial_timeout`, 10 s by default, bounds each dial, not the unit. A unit of a rule with n targets therefore waits at most n times `ingress_dial_timeout` before a target takes it or the bridge ends it: 80 s for a rule of eight targets whose every dial times out at the default. A target that is out is dialled only after the untried targets that are in, and a target whose dial timed out is passed over for 30 s, so the next units skip it while another target is in. A unit makes no further dial once the rule's route is cancelled.

### Targets of a udp Rule

For a `udp` rule a dial is a send of a client's datagram (see [Rule Entries](#rule-entries)), so a `udp` target goes out only when that send, or the opening of the flow's socket, fails, as when the compiled policy blocks the send or no route reaches the target. A `udp` target whose node is down still accepts the send: the flow's socket is unconnected, the kernel sends the datagram, and no error comes back to the send. Such a target is never passed over: it keeps its turn in the round robin, and the datagrams of its flows are lost until it returns. The bridge does not count a flow that its target never answers as a failed dial: a one-way protocol never answers, and the rule would read its healthy targets `failed`.

A flow keeps its target: every datagram of the client goes to the target the flow was placed on. On a rule with another target, a send that fails on a flow whose last send succeeded closes the flow with the reason `target_failed` and sends the same datagram to another target on a new flow, which the client's later datagrams follow. When no target takes a datagram, one flow of the client stays open with its failed send, so each further datagram costs one send, and the first datagram after another target of the rule is in again moves the client there. A rule with one target keeps the flow open on a failed send, as before.

### Reporting the Targets

The bridge reports the last dial to each target in the `targets` of the rule's entry in the ingress status report (see [Rule Entries](#rule-entries)). The control plane reads a rule whose report shows a failed target while the rule's own dial did not fail as `degraded`, so an operator sees the failed instance that failover hides from the clients.

plexd v0.36.0 and earlier read no `targets`. They forward every unit of a rule to `target_address:target_port`, the rule's first target, and send no target entries, so every target of their rules reads `not_reported` and no rule reads `degraded`.

## Routing a Request

The bridge reads HTTP on a host of an SNI port whose `terminate` or `acme` rules have request conditions. The host's table entry, an `ingressHost` with `http` set, holds the routes of every rule that shares the host, in precedence order. After the TLS handshake (see [TLS Termination](#tls-termination)) the bridge reads each request on the client connection, in HTTP/2 or HTTP/1.1 as the handshake negotiated, picks one of the host's rules for it by its path and header fields, and forwards it to one of that rule's targets. A host whose rule has no conditions, and every `passthrough` rule, are forwarded as bytes (see [Routing a Connection](#routing-a-connection)).

`Setup` starts one `http.Server` per manager on an `ingressConnQueue`, a `net.Listener` whose `Accept` returns the handshaken connections `serveConn` pushes. `Teardown` closes the server and waits for its `Serve` to return, and a connection pushed after that is closed. The connection under each TLS session is an `ingressHTTPConn`: it replays the peeked ClientHello, carries the listener and the ClientHello's server name that the requests are routed by, and closes when the manager's context or the host's context is done. Its `Close` runs once, closes the socket and counts the connection out of `status.ingress.connection_count`, and never takes the manager's lock. The server's `ConnContext` puts the `ingressHTTPConn` into the context of each request. The server sets `DisableGeneralOptionsHandler`: without it `net/http` would answer an `OPTIONS *` request with `200` by itself, and with it the request reaches the handler, which answers `400` as for any other request target that does not start with `/`.

### Matching a Request

The handler, `serveHTTP`, takes these steps for each request:

1. It loads the listener's current routing table and matches the connection's server name, so each request follows the rules of the last `Apply`. When the name no longer routes to a served host whose rules have conditions, or routes to one whose client authorities differ from those the connection's handshake verified the client against (see [Client Certificates](#client-certificates)), it aborts the request with `http.ErrAbortHandler`: an HTTP/1.1 client sees its connection close, and an HTTP/2 client sees the request's stream reset.
2. It answers `421 Misdirected Request` when the request's authority, `Host` in HTTP/1.1 and `:authority` in HTTP/2, names a host this one does not serve. `hostCovers` compares the authority without its port and without one trailing dot, in lowercase, as `match` compares a server name, so `*.example.com` covers one label in place of the `*`. The port's table must also route the authority to the host that serves the connection, so a name of an exact host beside the wildcard that matched the server name gets `421` too. An HTTP/2 client reuses a connection for every name its certificate covers (RFC 9113, section 9.1.1), and without the check a request for another host would be routed by this host's rules. An empty authority, which an HTTP/1.0 request without `Host` has, is covered by no host.
3. It answers `400 Bad Request` for a `CONNECT` request, for a request target that does not start with `/`, such as the `*` of `OPTIONS *`, and for a path with a `.` or `..` segment, written literally or with `%2e` in either case (`hasDotSegment`). Without that refusal `/api/../internal` would match the prefix `/api` and reach a path of that target the rule does not publish. Browsers, curl and every RFC 3986 client remove dot segments before they send.
4. It picks the first of the host's routes, in precedence order, whose conditions the request matches (`ingressHost.route`). When none matches, it answers `404 Not Found` and dials nothing, also on a host whose only rule the request does not match.
5. It forwards the request through the route's proxy, under a context that ends with the request's context or with the route's (see [Forwarding a Request](#forwarding-a-request)).

The path a route matches is `r.URL.EscapedPath()`: the path as the client sent it, percent-encoded, without the query. The bridge compares it byte for byte, with case, and decodes nothing, merges no slashes and resolves no dot segment: a normalized path could differ from the one the target receives. A route matches when its path prefix matches and each of its header conditions matches:

- A path prefix matches the path equal to it and every path that continues with `/` after it: `/api` matches `/api` and `/api/users`, and neither `/apix` nor `/API`. An empty prefix and `/` match every path.
- A header condition matches when one field line of its name carries exactly its value. The name compares without case, as `net/http` keys the fields, and the value with case, after the whitespace trim of HTTP parsing. A second field line of the name with the value matches. A list value `a, b` on one line does not match `a`, and neither does a request without the field.

Of the routes that match, the first in precedence order wins: the longer path prefix, an empty one counting as `/`; then more header conditions; then the lower slug in byte order; then the lower id. The control plane keeps slugs unique within a bridge, so a request that several rules match has one winner. For the sample block, `/api/users?x=1` on `shop.example.com` reaches the target of `shop-api` as `/users?x=1`, and `/apix` and `/` reach the target of `shop-web` as they arrived.

### Answers of the Bridge

The bridge answers a request by itself in five cases, each with its status text as a `text/plain; charset=utf-8` body written by `http.Error`, such as `Not Found`:

| Status | `reason` | Cause |
| --- | --- | --- |
| `400 Bad Request` | `bad_path` | A `CONNECT` request, a request target that does not start with `/`, or a path with a dot segment |
| `404 Not Found` | `no_matching_rule` | No route of the host matches the request; nothing is dialed |
| `421 Misdirected Request` | `misdirected` | The host does not cover the authority, or the port routes the authority to another host |
| `502 Bad Gateway` | `dial_failed` | No target of the rule took the request, and the last dial failed with a reason other than `timeout`: `refused`, `unreachable`, `policy_denied` or `other` |
| `502 Bad Gateway` | `target_error` | The target broke the exchange before its response header: it closed the connection, or sent something that is no HTTP response. The bridge asks no other target: the request may have reached this one |
| `504 Gateway Timeout` | `dial_failed` | No target of the rule took the request, and the last dial failed with the reason `timeout` |

`net/http` answers two more cases itself, before `serveHTTP` runs: `400` for a malformed request, and `431 Request Header Fields Too Large` for a request header over 64 KiB (see [Limits](#limits)). A client that goes away while the target works on its request gets nothing: the request to the target ends with the client's, the rule's dial record stays as it was, and the bridge logs no line for it.

Each answer of the bridge logs the Debug line `ingress request not forwarded` with `listen_port`, `remote`, `server_name`, `status` and `reason`, with `rule_id` and `slug` once a rule matched, and with `error` for a `502` or `504`. No line of the bridge carries a header value, nor a request's path or query: a header value can be a routing token, and a URL can hold a credential. The level is Debug because a public port draws scanners. A forwarded request logs nothing.

A request in flight is aborted, as in step 1, when:

- its rule changes or leaves the block: `Apply` cancels the rule's route, which ends the request's context;
- the host's mode, Secret or `client_auth` changes, the host leaves the block, or its certificate is dropped: the host's context ends, which closes the client connection;
- the manager stops;
- the target breaks the exchange after its response header, when no status can be sent any more.

When only one rule of a host changes, the requests in flight on the host's other rules complete, and of the host's client connections only an HTTP/1.1 connection whose request was aborted closes.

### Forwarding a Request

Each route with conditions has an `httputil.ReverseProxy` of its own, which `newRouteProxy` builds whenever the route gets a new context, over an `http.Transport` of its own, which the proxy's `Transport`, an `ingressFailoverTransport`, wraps:

- The transport speaks HTTP/1.1 in cleartext to the rule's targets over the mesh, whatever the client negotiated, as a terminating rule's target receives plaintext. It keeps the target connections alive and pools them per target: at most 32 idle ones to each target (`MaxIdleConnsPerHost`), each closed after 90 s without a request (`IdleConnTimeout`). A gRPC service needs HTTP/2 to its target and stays a `passthrough` rule.
- Its `Proxy` is nil, so no dial goes through `HTTP_PROXY` or `HTTPS_PROXY`. `DisableCompression` keeps it from asking for a compressed response of its own, so the client's `Accept-Encoding` and the encoding of the target's response pass unchanged.
- Its `DialContext` dials the address the transport asks for, one target of the rule, with `dialTarget`, under the route's context and within `bridge.ingress_dial_timeout`, records the outcome on that target with `recordDial`, and logs a failed dial with `bridge: ingress: dial target failed` through `logDialFailed`, the line of the byte forwarding. The error it returns, an `ingressDialError`, carries the dial's reason, which tells a `504` from a `502`.
- When the route's context ends, the transport closes its idle connections.

Each request is a unit of its rule (see [Several Targets](#several-targets)). `ingressFailoverTransport`'s `RoundTrip` picks the rule's targets in round-robin order. For each pick it sends a clone of the request whose `URL.Host` is the pick's address through the `http.Transport`, which reuses an idle connection to that target or dials one. When the `http.Transport` returns an `ingressDialError` while the route's context is live, the request moves on to the next pick. Any other result, a response or another error, is the request's. After the last pick it records the rule's unit as failed with `recordUnitFailed` and returns the last dial's error, which the proxy's `ErrorHandler` answers with `504` for `timeout` and `502` otherwise (see [Answers of the Bridge](#answers-of-the-bridge)). A request on a pooled target connection causes no dial and records nothing.

A request body travels with each attempt: `RoundTrip` wraps a body once in an `ingressRetryBody` that every attempt sends. Its `Close` does nothing, so the attempt that failed cannot close the body the next attempt sends. Measured with Go 1.26.6 on 2026-11-19: when `DialContext` fails, `http.Transport.RoundTrip` has read 0 bytes of the request body and has called its `Close` once, and a second `RoundTrip` with the same body under a `Close` that does nothing delivers a body of 100,000 bytes whole, with `Content-Length` and chunked. `net/http` closes the server's request body when the handler returns, and earlier, when the handler writes its header after the body was read whole.

Once the body returned `io.EOF`, `ingressRetryBody` returns `io.EOF` without reading it again. `http.Transport` reads a body with `Content-Length` once more after its length to see the end. A target that answers before that read lets the proxy write the header first, and the read found the server's body closed: the transport failed it with `http: invalid Read on closed Body` and closed the target connection in the middle of the response, so the client read a cut response. Measured with Go 1.26.6 on 2026-11-28, on four loaded CPUs, before the change: 9 of 1,500 runs of the `Content-Length` case of `TestIngressHTTP_FailoverKeepsTheRequestBody` read `unexpected EOF`.

`Apply` carries the proxy of an unchanged rule with the rule's context, so the rule keeps its target connections across a pull.

The proxy's `Rewrite` sets the host of the outgoing URL to the first target's address, a placeholder that `ingressFailoverTransport` replaces for each pick, and sends the target:

- The path and the query as the client sent them. `httputil.ReverseProxy` drops query parameters it cannot parse before `Rewrite`, and `Rewrite` puts the raw query back (`Out.URL.RawQuery = In.URL.RawQuery`).
- On a rule with `strip_path_prefix`, the path without the rule's prefix: `Rewrite` removes the prefix from the front of `In.URL.EscapedPath()`, sends `/` when nothing is left, keeps the percent-encoding of the rest, and sets `X-Forwarded-Prefix` to the prefix. For the prefix `/api`, `/api/users%2Fx?a=1;b=2&c` reaches the target as `/users%2Fx?a=1;b=2&c`, and `/api` as `/`. A rule without `strip_path_prefix` sends no `X-Forwarded-Prefix`.
- The client's `Host`, unchanged.
- `X-Forwarded-For` with the client's address alone, `X-Forwarded-Host` with the request's `Host`, and `X-Forwarded-Proto: https` (`ProxyRequest.SetXForwarded`). The target connection comes from the bridge, so these fields are where the target learns the client.
- On a host with `client_auth`, `X-Forwarded-Client-Cert` with the client's verified certificate, in Envoy's form with the keys `Hash` and `Subject`: `Hash=<lowercase hex SHA-256 of the leaf's DER>;Subject="<DN>"` (`forwardedClientCert`). `<DN>` is the leaf's `Subject.String()`, which writes a quote as `\"`, with every byte below 0x20, the byte 0x7F and every byte from 0x80 up written as a backslash and two uppercase hex digits. A leaf with the common name `client` and the organization `Acme, Inc.` reads `Subject="CN=client,O=Acme\, Inc."`, and a certificate without a subject `Subject=""`. A carriage return and a line feed in a subject read `\0D\0A`, and an `ë` reads `\C3\AB`. `net/http` refuses a field value with a control byte, so the escape keeps a hostile subject from failing or forging a request. The HTTP server receives the `*tls.Conn` itself, so `net/http` sets the request's `TLS` for HTTP/1.1 and HTTP/2 alike, and `Rewrite` sets the field when the request's `TLS` holds a peer certificate. The bridge asks for a client certificate only on a host with `client_auth`, so a request of any other host carries none and gets no field.

The bridge is the first proxy, so a client's value in one of these fields is a claim. `httputil.ReverseProxy` removes the client's `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto` before `Rewrite`, and `Rewrite` removes every other field whose name starts with `X-Forwarded-`, a client's `X-Forwarded-Prefix` and `X-Forwarded-Client-Cert` included, before it sets its own. A target therefore receives `X-Forwarded-Client-Cert` once, from the bridge, also when the client sent one, and on a host without `client_auth` not at all. Every other field passes unchanged, apart from the hop-by-hop fields of the client's connection, such as `Connection`, the fields it names, and `Keep-Alive`, which `httputil.ReverseProxy` removes. The target's response reaches the client with its status, fields and body, again without its hop-by-hop fields.

### Upgrades

An HTTP/1.1 upgrade, such as a WebSocket, is carried. The proxy forwards the upgrade request with its `Connection: Upgrade` and `Upgrade` fields, and after the target's `101 Switching Protocols` it copies bytes both ways until one side closes or the request's context ends, so a change or removal of the rule closes the upgraded connection. The upgraded connection counts in `connection_count` until it closes, and closes with the host's and the manager's context like any other client connection.

WebSocket over HTTP/2 (RFC 8441) is not offered. Go's HTTP/2 server announces `SETTINGS_ENABLE_CONNECT_PROTOCOL` only under `GODEBUG=http2xconnect=1`, which plexd does not set, so a browser opens an HTTP/1.1 connection for a WebSocket by itself. `net/http` refuses an extended `CONNECT` over HTTP/2, one that carries `:protocol`, with a stream error, and `serveHTTP` answers any other `CONNECT` with `400`.

## Forwarding Datagrams

A `udp` rule is served on the UDP socket of its listen port, which `IngressController.ListenUDP(":<port>")` opens on the dual-stack wildcard address, as the relay's socket is. The socket's read loop, `serveUDP`, reads the datagrams into one buffer of 65,535 bytes (`ingressUDPBufSize`), the largest UDP payload, and forwards each, a zero-length datagram included, on the flow of its source address and port. A client that reaches the socket as an IPv4-mapped IPv6 address counts by its IPv4 address. A read error other than the socket's close is logged at Debug, and the loop reads on.

A flow carries the datagrams of one client address and port, a unit of the rule (see [Several Targets](#several-targets)). It owns a UDP socket toward one target of the rule, the flow's target, so the target tells the clients of a rule apart by the bridge's source port, and its answers return to the client the flow belongs to. The target sees the bridge's mesh address as the source, as it does for a TCP connection; the client's address does not reach it. `openUDPFlowConn` opens the flow's socket: a probe UDP socket connected to the target, which sends nothing, picks the source address of the kernel's route to the target and is closed, and the flow's socket is bound to that address with a port the kernel picks. The flow's socket is unconnected, so a send reports only what the send itself fails with. A connected socket would report an ICMP error that an earlier datagram caused, such as port unreachable, on a later read or write, which would make the outcome of a send depend on a race. Bound to the mesh-side address, the flow's socket is not reachable through the bridge's public addresses.

For each datagram the read loop:

1. Looks the client's flow up under the lock of the socket's flows. A flow whose route is cancelled, because the rule changed or was removed, counts as absent and is closed with the reason `route_cancelled`. A flow it finds moves to the front of the socket's flows, ordered by the client's last datagram, and its last activity is set to now.
2. Without a flow, places the client with `placeUDPFlow` on the route the socket holds at that moment. A route that is cancelled already, in the moment between the cancel and the store of the next route in `Apply`, opens no flow, and the datagram is dropped. At the bound it first closes the least recently active flow (see below). It then picks the rule's targets in round-robin order, and for each pick opens a flow socket toward that target and sends the datagram. A socket that does not open and a send that fails are that target's failed dial, and the datagram goes to the next pick. The first send that succeeds is recorded, and its flow is registered. When no pick takes the datagram, the rule's unit is failed, the datagram is dropped, and the flow of the last pick whose socket opened is registered with its failed send, so the client's later datagrams cost one send each. When no socket opened, no flow opens, and the client's next datagram tries again. A new flow counts in `status.ingress.connection_count` until it is closed, and it closes itself when its route is cancelled: the rule changed or was removed, or the manager stopped.
3. With a flow whose last send failed while another target of the rule is in, closes the flow with the reason `target_failed` and places the client as in step 2.
4. Otherwise sends the datagram to the flow's target with `WriteToUDPAddrPort`, outside the lock. A send that fails because the flow was closed meanwhile (`net.ErrClosed`) is no dial. A send that counts as a dial, as listed in [Rule Entries](#rule-entries), is recorded on the flow's target. When that dial failed and the rule has another target, the flow is closed with `target_failed` and the same datagram is placed as in step 2, the flow's target counted as tried. When it failed and the rule has one target, the rule's unit is failed, the datagram is dropped, and the flow stays open. Any other failed send drops the datagram and leaves the flow open.

Each flow's reply loop reads the target's datagrams and writes each to the client from the rule's socket. A datagram from any source but the target's address and port is dropped and changes nothing: it does not reach the client and does not count as the target's answer. Every other datagram marks the flow answered, sets its last activity, and is written to the client; a failed write is logged at Debug and leaves the flow open. A read error other than an expired deadline or the socket's close closes the flow with the reason `read_failed`, so no error can spin the loop.

A flow is closed with the reason `idle` after a time without a datagram in either direction: 30 s (`ingressUDPUnansweredTimeout`) while the target has not answered it, and 120 s (`ingressUDPAnsweredTimeout`) once it has. A datagram that the reply loop drops for its source does not count. These are the Linux conntrack defaults `nf_conntrack_udp_timeout` and `nf_conntrack_udp_timeout_stream`, and 120 s is the floor RFC 4787 REQ-5 sets for a NAT mapping, so a flow outlives the client's own NAT mapping in the common case. The reply loop reads with a deadline of the last activity plus the timeout, and closes the flow when the deadline passes and no datagram moved the last activity meanwhile. It decides under the lock of the socket's flows, which the read loop holds while it sets the last activity of a flow it found, so a flow the read loop is about to send on is never closed as idle. The timeouts are constants, which the manager holds in its unexported fields `udpUnansweredTimeout` and `udpAnsweredTimeout` so that a test can shorten them.

One `udp` rule holds at most `bridge.max_ingress_udp_flows` flows, 1024 by default, which the manager holds in its unexported field `maxUDPFlows`. At the bound, a datagram of a new client first closes the flow whose client sent least recently, with the reason `evicted`, and the bridge logs the Warn `ingress udp flow table full, closing the least recently active flow` at most once per minute (`ingressUDPFullWarnInterval`) per socket, with `evicted`, the flows evicted since the last such line. Dropping the new client's datagram instead would refuse the clients of a DNS rule above 34 queries per second: a resolver uses a new source port per query, and 1024 flows over 30 s make room for about 34 new ones per second.

A flow is closed once, for the first of these reasons, which the Debug line `ingress udp flow closed` names: `idle`, `evicted`, `route_cancelled`, `read_failed`, `target_failed` when a failed send moves the client to another target, and `listener_closed` when the rule's socket closes. `Apply` keeps the route of an unchanged rule, and with it every flow of the rule, so the target sees a client's next datagram from the same source port. A changed rule, such as one with another `port` in `targets`, gets a new route: its flows are closed with `route_cancelled`, and the client's next datagram opens a flow to a target of the new rule. When the rule's socket is closed, because the rule left the block or the manager stopped, the read loop ends, closes every flow still open with `listener_closed` and waits for their reply loops, and only then does `Apply` or `Teardown` log `ingress listener closed`.

Replies leave from the rule's socket, which is bound to the wildcard address, so their source address is the one the kernel's route to the client selects. The bridge does not read the address a datagram was sent to (`IP_PKTINFO`). When a client sent to the address the route to it selects, as on a bridge whose one public address carries the route to its clients, the two are the same. Otherwise, such as on a host with several addresses on one interface, the client gets the replies from another source address, and a client that checks the source of an answer, as a connected UDP socket does, drops them. Clients of such a host reach a `udp` rule only through the address the bridge's route to them selects.

Each datagram travels as one datagram, unchanged, in both directions: the read buffers of the rule's socket and of every flow hold 65,535 bytes, so none is cut short. A datagram the kernel refuses to send is lost. A refused send to the target is a failed send of the flow (see [Rule Entries](#rule-entries)), and a refused write to the client, such as an answer larger than an IPv4 datagram carries, is logged at Debug.

A flow holds one socket, one goroutine and one read buffer of 64 KiB, so a full table of 1024 flows holds about 67 MB of buffers per `udp` rule. A datagram on an open flow costs one lock, one map read and one send, and while the flow's last send failed also the lock of the rule's balancer. A datagram that opens a flow also opens and closes the probe socket and opens the flow's socket, once for each target it tries. The unit's `LimitNOFILE=65536` covers 20 `udp` rules, the default `bridge.max_ingress_rules`, at the default bound.

## Applying the Block

`Apply(ctx, block)` makes the manager serve exactly the block it is given:

1. It returns `bridge: ingress: manager is not active` before `Setup` or after `Teardown`. On a bridge that opts out it serves nothing and returns nil (see [Desktop Relay Claim](#desktop-relay-claim)).
2. It checks the block's `acme` member with `checkACMEDirectory(block.ACME, cfg.ACMEDirectoryURLs)` and plans the rules with the outcome. It then plans the desktop relay's claim, when one is set, with `planDesktopRelay` (see [Desktop Relay Claim](#desktop-relay-claim)), so every `Apply` binds a port of the claim whose bind failed again.
3. It deletes the certificate entries of the Secret names no held rule names any more.
4. A route whose rule is unchanged, compared with `IngressRule.Equal` and so with `protocol`, `certificate_secret_name`, `conditions`, `strip_path_prefix` and `client_auth` included, a `ca_bundle` by its text, keeps its context and its established connections or flows, and a route with conditions also keeps its proxy and with it its target connections. Every other planned route gets a new context, and one with conditions a new proxy. Every route of the last `Apply` that is not carried over is cancelled, which closes its connections and flows and aborts its requests in flight. Other rules on the port keep theirs. A host whose rules have conditions then takes over the context of the host the port's current table holds under the same key, the exact host or the wildcard suffix, when that host's rules have conditions too and its lead rule names the same mode, the same `certificate_secret_name` and the same `client_auth` as the new lead rule: neither carries one, or both carry the same `ca_bundle` text (`sameTermination`); otherwise it gets a new context. Every current host with conditions that no planned host took over is cancelled, which closes its client connections. A pull that adds, changes or removes one rule of such a host therefore keeps the host's client connections, and a changed mode, Secret or `client_auth` closes them. Each planned route takes its rule's balancer, the one it had or a new one, as [The Balancer](#the-balancer) describes. A route with client authorities takes the refusal record of the last `Apply` when that record belongs to the rule's `ca_bundle` text, and an empty one otherwise, so a changed bundle clears the rule's refusals (see [Client Certificates](#client-certificates)).
5. For a TCP port in the plan without a listener, it calls `IngressController.Listen(":<port>", nil)`, also for the challenge-only port 443 and the ports of the claim. On an error it cancels the port's planned routes and hosts, marks the port's `tcp` rules `listen_failed`, and the claim `bind_failed` when the port is the claim's own, goes on with the other ports, and adds `bridge: ingress: listen on :<port>: <error>` to the result.
6. For a TCP port with a listener, it stores the new routing table. The listener is not rebound, also when the port changes between a plain rule and SNI rules.
7. For each port of the `udp` rules, in ascending order, it stores the new route when the port has a UDP socket, and otherwise calls `IngressController.ListenUDP(":<port>")` and starts the socket's read loop. On an error it marks that port's `udp` rule `listen_failed`, goes on with the other ports, and adds `bridge: ingress: listen on udp :<port>: <error>` to the result. The failed binds are kept per protocol, so a failed TCP bind of a port number leaves a `udp` rule on that number served, and the reverse.
8. It closes the listener of a TCP port and the socket of a UDP port that left the plan. Once it released its lock, it waits for the accept loop of each such listener and for the read loop of each such socket, which waits for the reply loops of its flows. It waits outside the lock so that `RuleReports` and the other status readers do not wait for them.
9. It calls `ACMEManager.Configure(settings, hosts, driven...)` with the hosts of the `acme` rules that end the `Apply` without a reason, so an `acme` rule whose port failed to bind (`listen_failed`) does not keep the account. When the claim may order, its port bound and it read no reason, `driven` is the relay's host and `settings` the relay's `acme` settings, the block's member when it has one and the claim's otherwise; without such a claim `settings` is the block's member and `driven` is empty (see [Driven Hosts](acme-sni.md#driven-hosts)). Without an `acme` rule or such a claim the call retires the ACME account. Because the call follows the binds, port 443 is bound before the account asks the CA for a certificate (see [The Challenge on Port 443](acme-sni.md#the-challenge-on-port-443)).
10. It signals `ReportChanged` and `DesktopRelayTLSChanged`.
11. It loads, replaces or drops the certificates of the held `terminate` rules with `loadCertificates` (see [Certificates from the Secret Store](#certificates-from-the-secret-store)).
12. It returns the listen errors joined, the claim's among them, or nil.

`Apply` does not read the block's `enabled` member: [IngressReconcileHandler](#ingressreconcilehandler) hands it the zero block when the pull does not enable ingress.

A second `Apply` with the same block, after one whose binds all succeeded, binds nothing, cancels nothing, keeps every connection and flow, every target connection of a rule with conditions, and the ACME account as they are, and logs no rule or listener line again. It is not free of side effects: its `loadCertificates` still fetches a version whose last fetch failed once that version's next attempt is due, and logs `ingress certificate loaded` when the retry succeeds (see [Certificates from the Secret Store](#certificates-from-the-secret-store)). A failed bind fails the reconcile cycle, so the reconciler keeps its snapshot, and the next pull tries the bind again.

## Ports Below 1024

A listen port below 1024, such as 443, 80 or 53, needs `CAP_NET_BIND_SERVICE`, for the UDP socket of a `udp` rule as for the TCP listener of a `tcp` rule. So does the challenge-only port 443 a bridge opens for an `acme` rule on another port or for the desktop relay's host, and the relay's TLS port when it is below 1024. The systemd unit `plexd install` writes and `deploy/systemd/plexd.service` grant it (see [Bare-Metal Packaging](../deployment/bare-metal-packaging.md)). When the bind fails with a permission error on such a port, `bridge: ingress: listen failed` carries `hint="ports below 1024 need CAP_NET_BIND_SERVICE"` beside `protocol`, which names the socket that failed.

A unit an earlier release wrote keeps `CAP_NET_ADMIN CAP_NET_RAW` until `plexd install` writes it again. Until then, this drop-in adds the capability, because systemd merges repeated capability lines:

```ini
# /etc/systemd/system/plexd.service.d/bind-service.conf
[Service]
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
```

Run `systemctl daemon-reload` and `systemctl restart plexd` after adding it. A host firewall plexd does not manage must open the listen ports too, TCP for the `tcp` rules and UDP for the `udp` rules, and TCP port 443 for a bridge that serves `acme` rules or the desktop relay over TLS. The relay's own ports are listed in [Ports and the Host Firewall](desktop-relay.md#ports-and-the-host-firewall).

## IngressController

Interface abstracting the sockets of public ingress for testability: a TCP listener for each listen port of the `tcp` rules and a UDP socket for each listen port of the `udp` rules.

```go
type IngressController interface {
    Listen(addr string, tlsCfg *tls.Config) (net.Listener, error)
    Close(listener net.Listener) error
    ListenUDP(addr string) (*net.UDPConn, error)
}
```

| Method      | Description |
|-------------|-------------|
| `Listen`    | Creates a TCP listener on `addr`. The manager always passes a nil `tlsCfg`: it runs the TLS handshake of a terminating rule itself, after the peek |
| `Close`     | Closes the given listener; idempotent |
| `ListenUDP` | Opens a UDP socket on `addr`. The manager closes the socket itself |

`StdIngressController` implements `Listen` with `net.Listen`, and `ListenUDP` with `net.ResolveUDPAddr` and `net.ListenUDP`: an address without a host, such as `:53`, binds the dual-stack wildcard address, as the relay's socket does.

## IngressManager

```go
func NewIngressManager(ctrl IngressController, cfg Config, logger *slog.Logger, acme *ACMEManager, certs CertificateSecretFetcher) *IngressManager
```

Neither `acme` nor `certs` may be nil. In bridge mode, `plexd up` reads the node secret key with `identity.SecretKey()` (an error fails `plexd up` as `plexd up: <error>`) and builds `nodeSecretFetcher` with it once, when the bridge serves public ingress, the desktop relay, user access or site-to-site tunnels. Unless both `bridge.ingress_enabled` and `bridge.desktop_relay_enabled` are `false`, it builds the `ACMEManager` over the cache directory (`bridge.acme_cache_dir`, or `<data_dir>/acme`) and passes the two to `NewIngressManager`. The manager holds the account of the `acme` rules and of the desktop relay's host. A bridge that opts out of public ingress and runs the desktop relay builds both for the relay alone (see [Activation](#activation)). A bridge that opts out of both builds neither manager and reads no node secret key for them; it reads the key for user access or site-to-site tunnels unless `bridge.user_access_enabled` and `bridge.site_to_site_enabled` are `false` too.

Concurrent-safe via `sync.Mutex`. The connection counter, which counts the open connections of the `tcp` rules and the open flows of the `udp` rules, is an `atomic.Int64`. Each UDP socket guards its own flows with a lock of its own, so a datagram on an open flow takes no manager lock. A request on a host whose rules have conditions takes no manager lock either: `serveHTTP` reads the listener's table without one, and a dial is recorded under the lock of the rule's balancer (see [The Balancer](#the-balancer)).

| Method                | Signature                                                   | Description |
|-----------------------|-------------------------------------------------------------|-------------|
| `Setup`               | `() error`                                                  | Marks the manager active and starts the HTTP server that reads the requests of the hosts whose rules have conditions (see [Routing a Request](#routing-a-request)); a no-op when both `IngressOptedOut()` and `DesktopRelayOptedOut()` are true |
| `Apply`               | `(ctx context.Context, block api.IngressConfig) error`      | Serves exactly this block (see [Applying the Block](#applying-the-block)) |
| `SyncSecretInventory` | `(ctx context.Context, inventory []api.NodeStateSecret)`    | Takes the pull's secret inventory and loads, replaces or drops the certificates of the held `terminate` rules (see [Certificates from the Secret Store](#certificates-from-the-secret-store)); a no-op when inactive |
| `RuleStates`          | `() []IngressRuleState`                                     | The outcome of the last `Apply`, one entry per rule, in block order, with each `terminate` rule's certificate state |
| `RuleReports`         | `() []IngressRuleReport`                                    | What the ingress status report says per rule: listener, certificate, how the last unit ended, the last dial to each target and, on a rule with `client_auth`, that the bridge enforces it and the last refusal per reason (see [Rule Entries](#rule-entries)); nil when inactive or when the bridge opts out of public ingress |
| `ReportChanged`       | `() <-chan struct{}`                                        | Signalled, without blocking, when what `RuleReports` returns may have changed; capacity 1 |
| `SetDialPolicy`       | `(p IngressDialPolicy)`                                     | Sets the policy that names a failed dial `policy_denied`; called before `Setup`. Without one, no dial reads `policy_denied` |
| `SetDesktopRelayClaim` | `(c *DesktopRelayClaim) error`                             | Sets the desktop relay's claim, nil ends it (see [Desktop Relay Claim](#desktop-relay-claim)) |
| `DesktopRelayTLS`     | `() (state, reason string)`                                 | The relay's TLS state; both empty without a claim |
| `DesktopRelayTLSChanged` | `() <-chan struct{}`                                     | Signalled, without blocking, when what `DesktopRelayTLS` returns may have changed; capacity 1 |
| `Teardown`            | `() error`                                                  | Cancels every route and host, which closes every connection and every flow, closes every listener and UDP socket, the relay's ports included, and the HTTP server, and forgets the inventory, every certificate, every rule's balancer and refusal record, and the relay's claim; a connection handed to the relay stays open. Returns once every accept loop, read loop and reply loop has ended and the HTTP server's `Serve` has returned; joins close errors; a no-op when inactive |
| `IngressStatus`       | `() *api.IngressInfo`                                       | The `status.ingress` report entry; nil when inactive or when the bridge opts out of public ingress |
| `IngressCapabilities` | `() map[string]string`                                      | `{"ingress": "true", "max_ingress_rules": "<n>"}`; nil when `IngressOptedOut()` is true. It names no UDP capability: the control plane reads none |

```go
type IngressRuleState struct {
    Rule   api.IngressRule
    Served bool
    Reason string // empty when served
    Detail string // the field of an invalid rule, the slug of the held rule it conflicts with or of the rule that takes the challenge port, the ACME directory URL, the Secret name, or the defect of a client CA bundle
    held   bool   // the rule keeps its slot

    reportsTargets bool // the pull carried the rule's targets, so its report entry carries target entries
}
```

`logRuleChanges` reads the unexported `held`, so a held rule with a reason, such as an `acme` rule whose directory is refused, still logs `ingress rule added` and `ingress rule removed`.

```go
type IngressRuleReport struct {
    RuleID            string
    Listener          string    // api.IngressListener*
    ListenerReason    string
    Certificate       string    // api.IngressCertificate*; empty when the rule does not listen
    CertificateReason string
    Dial              string    // api.IngressDial*; empty when the rule does not listen
    DialReason        string
    DialAt            time.Time // zero unless Dial is succeeded or failed
    // Targets holds the entries of the rule's targets in the order of
    // targets (see Rule Entries); nil when the rule does not listen or
    // its pull entry carried no targets.
    Targets []IngressTargetReport
    // ClientAuthEnforced is set for a rule that listens and whose pull
    // entry carries client_auth: the bridge verifies every client of the
    // rule, or serves none of them (client_ca_invalid).
    ClientAuthEnforced bool
    // ClientRefusals holds the last refusal per reason of such a rule, in
    // the order no_certificate, unknown_authority, certificate_expired,
    // certificate_invalid; nil before the first refusal and for every
    // other rule.
    ClientRefusals []IngressClientRefusalReport
}

// IngressClientRefusalReport is the last client the bridge refused for one
// reason on a rule with client_auth.
type IngressClientRefusalReport struct {
    Reason string    // one of the IngressRefusal* constants
    At     time.Time // when the bridge refused that client
}

// IngressTargetReport is the last dial to one target of a rule.
type IngressTargetReport struct {
    NodeID     string
    Port       int
    Dial       string    // api.IngressDial*
    DialReason string
    DialAt     time.Time // zero unless Dial is succeeded or failed
}

// IngressDialPolicy tells whether the node's compiled policy blocks a dial to target.
type IngressDialPolicy interface {
    // DialDenied reports whether the compiled policy blocks a dial of
    // protocol, tcp or udp, to target.
    DialDenied(protocol string, target netip.AddrPort) bool
}
```

`NewIngressManager` registers with `ACMEManager.OnIssuedChange`, so a change of the issued hosts signals both `ReportChanged`, for an `acme` rule's certificate state, and `DesktopRelayTLSChanged`, for the relay host's. The account holds one registration, so one function signals both. It takes `maxUDPFlows` from `cfg.MaxIngressUDPFlows`, and `Setup` logs it as `max_udp_flows`. `plexd up` sets the dial policy before `Setup` from `cmd/plexd/cmd/ingress_policy.go`: when a UDP connect to the target picks the node's mesh address as its source, `ingressDialPolicy` asks `Enforcer.AdmitsUDPDial` with that address for a `udp` rule's protocol, and `Enforcer.AdmitsTCPDial` for every other protocol. The manager passes the protocol of the rule whose dial failed. A mesh address that does not parse leaves the policy unset and logs the Warn `ingress: mesh ip is not an address, a policy-blocked dial is reported by its network error`.

`IngressStatus().RuleCount` counts the served rules with the certificate state applied, so a `terminate` rule counts only while it has a certificate. `ConnectionCount` counts the connections of the `tcp` rules from accept to close and the flows of the `udp` rules from open to close; a connection of the desktop relay's host leaves the count once the bridge hands it to the relay. `ACMEEnabled` is true exactly while the last `Apply` ended with an `acme` rule without a reason and the account is active (`ACMEManager.Active()`), so an account the relay's host alone keeps does not count. An `acme` rule whose port failed to bind reads `listen_failed` and does not count.

## IngressReconcileHandler

```go
func IngressReconcileHandler(mgr *IngressManager, logger *slog.Logger) reconcile.ReconcileHandler
```

Returns a `reconcile.ReconcileHandler` that serves the pull's `bridge.ingress` block when the block enables ingress. `mgr` is nil on a bridge that opts out with `bridge.ingress_enabled: false`, also when the desktop relay holds an ingress manager there, as the relay is nil on a bridge without relay consent in [`RelayReconcileHandler`](nat-relay.md#relayreconcilehandler). The handler honors the block's `enabled` member, and `Apply` serves exactly the block the handler hands it:

| `mgr` | Pulled block | What the handler does |
|---|---|---|
| any | nil snapshot | Returns nil |
| set | `Bridge` or `Ingress` nil | Applies the zero block |
| set | `enabled` true | Applies the block |
| set | `enabled` false, no rules | Applies the zero block |
| set | `enabled` false, at least one rule | Logs the Warn `ingress: the state pull carries rules but does not enable public ingress, closing every listener` with `rules=<n>`, then applies the zero block |
| nil | `enabled` true, at least one rule | Logs the Warn `ingress: the control plane enables public ingress, but bridge.ingress_enabled is false` with `rules=<n>`, and returns nil |
| nil | anything else | Returns nil without a log line |

`enabled` false covers a block without the member, which decodes to `false`. To apply, the handler passes its context and the block to `mgr.Apply(ctx, block)`, and on an error logs `ingress reconcile: apply failed` and returns it. A failed bind therefore fails the reconcile cycle, so the reconciler keeps its snapshot, and the next pull tries the bind again.

Reconcile handlers run only on a cycle with drift, but on every such cycle: a changed peer or policy runs the handler too. The handler therefore logs its two Warn lines only when the cycle's diff has `BridgeChanged` set. `enabled` is part of the bridge block the differ compares, so a flip of `enabled` is bridge drift, and each Warn is logged once per change of the pulled `bridge` block, the first pull after every start included, because the reconciler's snapshot starts empty. A cycle in which a handler fails keeps the old snapshot, so the next cycle sees the same bridge drift and logs the Warn again. Applying the zero block is not gated: it runs on every cycle with drift, and a zero block after a zero block changes nothing.

## IngressSecretInventoryHandler

```go
func IngressSecretInventoryHandler(mgr *IngressManager) reconcile.DispatchHandler
```

The handler runs on the dispatch seam, on every successful pull, drift or not (see [DispatchHandler](../core/reconciliation.md#dispatchhandler)). It returns for a nil `desired.Secrets`, which keeps the inventory the manager holds, and otherwise calls `mgr.SyncSecretInventory(ctx, *desired.Secrets)`. A pull whose only change is the `secrets` block reports an empty diff and runs no reconcile handler, so without this handler no reconcile handler would see a Secret rotation. Dispatch handlers run before the reconcile handlers of a cycle, so a cycle that brings a new rule and its Secret hands the inventory over first, and the `Apply` of that cycle fetches the certificate.

`cmd/plexd/cmd/up.go` registers `IngressReconcileHandler` whenever bridge mode runs, with `ingressRules`, and `IngressSecretInventoryHandler` only when `ingressRules` is set. `ingressRules` is the ingress manager while the bridge serves public ingress, and nil on a bridge that opts out, whose manager, when the desktop relay built one, serves the relay's claim alone. [`DesktopRelayReconcileHandler`](desktop-relay.md#desktoprelayreconcilehandler) follows right after the ingress handler. The reconciler calls its handlers in the order they were registered, so a cycle applies the rules before the relay sets its claim on the same listeners, and a port the rules freed is reported free in the same cycle:

```go
if ingressRules != nil {
    reconciler.RegisterDispatchHandler(bridge.IngressSecretInventoryHandler(ingressRules))
}
reconciler.RegisterHandler(bridge.IngressReconcileHandler(ingressRules, logger)) // nil on a bridge that opts out of public ingress
reconciler.RegisterHandler(bridge.DesktopRelayReconcileHandler(desktopRelay, logger))
```

## Ingress Status Report

A bridge reports with [`PUT /v1/nodes/{node_id}/ingress-status`](../core/api-endpoints.md#ingress-status) whether its local configuration serves public ingress, so the control plane refuses an ingress rule that no listener would serve, and how each ingress rule fares: whether its listener is up, whether its certificate is in place, whether a target took its last connection, request or client flow, how the last dial to each of its targets ended, and on a rule with `client_auth` that the bridge verifies the rule's clients and which clients it refused. Without the report, a Project operator who writes a rule for a bridge whose host opted out gets `201` and a bridge that never listens, and an operator whose published service is unreachable has to read the bridge's journal to learn why. Every node in bridge mode reports, whether or not it opts out, and a node outside bridge mode sends nothing. No configuration key turns the report on or off.

### Reported States

| State | `bridge.ingress_enabled` | Meaning |
|-------|--------------------------|---------|
| `enabled` | absent or `true` | The bridge serves the rules the pull enables |
| `opted_out` | `false` | The bridge serves no ingress rule and opens no listener for one whatever the pull says. An ingress manager it built for the desktop relay alone reports no rule |

The state follows from the local configuration alone, which plexd reads once per start, so one process always reports the same state. A report of `opted_out` carries the state alone.

### Rule Entries

An `enabled` report carries `rules`: one entry per rule of the last applied block, in the order of the pull, built from `IngressManager.RuleReports`. Each member after `listener` is sent exactly when the facet before it calls for it:

| Member | Values | Present |
|---|---|---|
| `id` | the rule's `id` from the pull | always |
| `listener` | `listening` or `not_listening` | always |
| `listener_reason` | a reason token | exactly when `listener` is `not_listening` |
| `certificate` | `not_required`, `ready` or `not_ready` | exactly when `listener` is `listening` |
| `certificate_reason` | a reason token | exactly when `certificate` is `not_ready` |
| `dial` | `none`, `succeeded` or `failed` | exactly when `listener` is `listening` |
| `dial_reason` | a reason token | exactly when `dial` is `failed` |
| `dial_age_seconds` | whole seconds from the dial to the report, floored, from 0 to 2147483647 | exactly when `dial` is `succeeded` or `failed` |
| `targets` | at most 8 target entries, one per target of the rule, in the order of `targets` | when `listener` is `listening` and the rule's pull entry carried `targets` |
| `client_auth_enforced` | `true` | exactly when `listener` is `listening` and the rule's pull entry carries `client_auth` |
| `client_refusals` | at most 4 refusal entries, one per reason, in the order `no_certificate`, `unknown_authority`, `certificate_expired`, `certificate_invalid` | when `client_auth_enforced` is sent and the bridge refused a client of the rule since it last began to hold the rule with its current `ca_bundle` text (see [Client Certificates](#client-certificates)) |

Each target entry names the target as the pull does and says how the last dial the bridge made to it ended, whatever unit caused it:

| Member | Values | Present |
|---|---|---|
| `node_id` | the target's `node_id` from the pull | always |
| `port` | the target's `port` from the pull | always |
| `dial` | `none`, `succeeded` or `failed` | always |
| `dial_reason` | a reason token | exactly when `dial` is `failed` |
| `dial_age_seconds` | whole seconds from the last dial to the target to the report, floored, from 0 to 2147483647 | exactly when `dial` is `succeeded` or `failed` |

Each refusal entry is the last client the bridge refused for one reason:

| Member | Values | Present |
|---|---|---|
| `reason` | `no_certificate`, `unknown_authority`, `certificate_expired` or `certificate_invalid` | always |
| `age_seconds` | whole seconds from the last refusal for the reason to the report, floored, from 0 to 2147483647 | always |

A rule that does not listen and a rule without `client_auth` carry neither `client_auth_enforced` nor `client_refusals`. A control plane older than [plexsphere/plexsphere#1121](https://github.com/plexsphere/plexsphere/pull/1121) refuses both as unknown members, but its pull carries no `client_auth`, so the bridge never sends them to it. A listening rule with `client_ca_invalid` reads `client_auth_enforced` `true`: it serves no client, so the rule's restriction holds. A refused client changes no other member of the rule's entry.

A rule from a pull without `targets`, as a control plane older than [plexsphere/plexsphere#1120](https://github.com/plexsphere/plexsphere/pull/1120) sends it, has no target entries, and neither has a rule that does not listen. Such a control plane refuses `targets` in a report as an unknown member, and a control plane that sends `targets` accepts them, so the pull tells the bridge which shape is safe. A target whose `node_id` is no UUID in canonical form, or is the zero UUID (`api.ValidIngressTargetNodeID`), has no entry, and neither has a target whose `node_id`, compared without case, and `port` an earlier target of the rule carried. The bridge serves both: the control plane refuses a whole report for one such entry.

A rule whose `id` is no UUID in canonical form, or is the zero UUID, has no entry, and neither has a rule whose `id` an earlier rule of the block carried, compared without case. The control plane refuses a whole report for one such entry, and the refused report would take the bridge's `state` with it. Both rules read `invalid_rule` or `duplicate_id` in the Warn `ingress rule not served`. A report carries no `detail`: a Secret name, a directory URL, a slug and an error text stay in the bridge's log.

The listener is read from the ports the last `Apply` bound, not from the rule's reason:

| Rule after the last `Apply` | `listener` | `listener_reason` |
| --- | --- | --- |
| not held | `not_listening` | its reason: `invalid_rule`, `listener_conflict` or `max_rules` |
| held, and its listen port is not bound for its protocol | `not_listening` | `listen_failed` |
| held, and its listen port is bound for its protocol | `listening` | none |

A `tcp` rule's port is bound when it has a TCP listener, and a `udp` rule's when it has a UDP socket, so a `udp` rule whose bind failed reads `listen_failed` while a `tcp` rule on the same port number reads `listening`, and the reverse. A held `acme` rule with a reason of the plan, such as `acme_directory_invalid`, on a port that failed to bind reads `listen_failed`. For a rule that listens:

| Rule | `certificate` | `certificate_reason` |
| --- | --- | --- |
| `passthrough`, which every `udp` rule is | `not_required` | none |
| `terminate` or `acme` whose `client_auth` bundle does not build, whatever its certificate | `not_ready` | `client_ca_invalid` |
| `terminate`, certificate loaded | `ready` | none |
| `terminate`, no certificate loaded | `not_ready` | `certificate_secret_not_listed`, `certificate_fetch_failed` or `certificate_invalid`, as `RuleStates` reads it |
| `acme` with a reason of the plan | `not_ready` | `acme_directory_invalid`, `acme_directory_not_allowed` or `acme_challenge_port_taken` |
| `acme`, `ACMEManager.Issued` true for its host | `ready` | none |
| `acme` otherwise | `not_ready` | `acme_not_issued` |

`acme_not_issued` reads until the last certificate request for the host succeeds: the obtain ahead of the first client or a client handshake (see [Obtaining a Certificate](acme-sni.md#obtaining-a-certificate)). A host whose obtain failed keeps it until a client's handshake makes `autocert` ask again and succeed; plexd does not retry the issuance of an `acme` rule's certificate on its own. The desktop relay's host is ordered on a schedule of the relay's own, and for an `acme` rule whose host is also the relay's only those orders count (see [Driven Hosts](acme-sni.md#driven-hosts)).

The rule's `dial` is how the rule's last unit ended after the bridge tried its targets (see [Several Targets](#several-targets)): `succeeded` when a target took it, and `failed` only when no target took it, with the `dial_reason` of the last target the bridge dialled for it. The unit is a client connection for a rule that forwards bytes (see [Routing a Connection](#routing-a-connection)), a request for a rule with conditions (see [Routing a Request](#routing-a-request)), and for a `udp` rule a client flow, whose sends count as dials as listed below. A target's `dial` is the last dial to that target, whatever unit caused it, and for a rule with one target the rule's `dial` and the target's are the same dial. The bridge never dials a target on its own to test it, so the rule's `dial` reads `none` until the first connection to a `tcp` rule or the first datagram to a `udp` rule, a target's `dial` reads `none` until the round robin reaches it, and a failed `dial` stays the rule's state until a later unit succeeds. A rule whose `targets` changed reads `none` for the rule and every target, and so does a rule removed and applied again. Each rule of a host whose rules have conditions reports its own entry, with the dials to its own targets: a request answered with `404` dials nothing, so a rule that no request matched reads `none` while its neighbours read their dials. A request on a pooled target connection dials nothing either: the rule dials when a request needs a new target connection, so its `dial_age_seconds` can exceed the age of its last request. The reason of a failed dial is the first of these that applies:

1. `policy_denied`: the dial policy says the node's compiled policy blocks a dial of the rule's protocol to the target (see below).
2. `timeout`: the dial did not complete within `bridge.ingress_dial_timeout`, or failed with a timeout error (`WSAETIMEDOUT` on Windows).
3. `refused`: the target's host refused the connection (`ECONNREFUSED`, `WSAECONNREFUSED`).
4. `unreachable`: no route reaches the target's host or network (`EHOSTUNREACH`, `ENETUNREACH`, and their Winsock names).
5. `other`.

For a `udp` rule a dial is a send of a client's datagram to a target (see [Forwarding Datagrams](#forwarding-datagrams)): the first send to each target the bridge tries for a client's flow, and every later send on a flow that ends differently from the one before it, a failure after a success or a success after a failure. A flow socket that does not open is a failed dial of its target as well. The record therefore costs one lock per flow and per change, not one per datagram on an open flow, and `dial_age_seconds` dates the last such dial, which is the first send of the newest flow while no outcome changes. The outcome is that of the send alone. A send the kernel accepts reads `succeeded` whether or not the target answers, and an ICMP answer of the target, such as port unreachable, never changes it, so a target whose service or node is down reads `succeeded`, and the bridge never passes it over (see [Targets of a udp Rule](#targets-of-a-udp-rule)). A send that fails because its flow was closed meanwhile, by a cancelled route or a failed read, never reached the target and records nothing.

A `udp` rule and its targets therefore read `policy_denied`, `unreachable` or `other` when a dial failed, and never `refused` or `timeout`: the flow's socket is unconnected, so no ICMP answer reaches a send, and a send has no deadline. On Linux a send that the nftables output chain drops fails with `EPERM` (`write: operation not permitted`), measured on 2026-11-18 with `TestNftablesController_Real`, and so reads `policy_denied` with the dial policy and `other` without one. What a send returns that pf on macOS or WFP on Windows blocks is not measured. Where a backend drops the datagram without an error, the send succeeds and the rule reads `succeeded`, although nothing reaches the target.

A rule grants no allow of its own, so the likeliest failure of a correct rule is a missing Policy for the bridge's dial, and its fix is in the control plane. On the bridge that failure looks like any other failed dial: the nftables backend ends a denied packet in a drop verdict, so the socket gets no error that names the policy, and what a blocked dial fails with differs by backend. `plexd up` therefore gives the manager a dial policy, which checks a failed dial against the ruleset the Enforcer installed, in user space, after the failure: `Enforcer.AdmitsTCPDial`, or `Enforcer.AdmitsUDPDial` for a `udp` rule (see [network policy](../networking/network-policy.md#methods)). The check applies only when the kernel would send the dial from the node's mesh address, which a UDP connect to the target tells without sending a packet. A target outside the mesh, the mesh address itself and a target no route reaches never read `policy_denied`. The kernel stays the only place that enforces: the bridge dials as before, and the check only names the reason. A failed dial costs one UDP socket and one pass over the installed rules; a dial that succeeds costs neither.

### Reporter

`IngressStatusReporter` (`ingress_status.go`) sends the report from a goroutine of its own.

```go
type IngressStatusClient interface {
    ReportIngressStatus(ctx context.Context, nodeID string, req api.IngressStatusRequest) (*api.IngressStatusResponse, error)
}

// IngressRuleReportSource is the part of *IngressManager the reporter reads.
type IngressRuleReportSource interface {
    RuleReports() []IngressRuleReport
    ReportChanged() <-chan struct{}
}

func NewIngressStatusReporter(interval time.Duration, nodeID string, client IngressStatusClient,
    optedOut bool, rules IngressRuleReportSource, logger *slog.Logger) *IngressStatusReporter
func (r *IngressStatusReporter) Run(ctx context.Context) error // returns nil when ctx is done
func (r *IngressStatusReporter) SetInterval(d time.Duration)
```

`*api.ControlPlane` satisfies `IngressStatusClient`. The state is fixed at construction: `api.IngressStateOptedOut` when `optedOut` is true, `api.IngressStateEnabled` otherwise. `rules` is nil on an opted-out bridge. A non-positive `interval` becomes 30 s, the default `heartbeat.interval`. `SetInterval` changes the interval while `Run` runs and ignores a value of 0 or less: `Run` takes it at its next select and restarts the interval, and a value set before `Run` applies from the first tick and is the `interval` of the started line. The 5 s gap of on-change sends stays. `plexd up` re-paces the reporter that way with a delivered `heartbeat_interval` (see [Loops on the Heartbeat Interval](../core/heartbeat-service.md#loops-on-the-heartbeat-interval)). The reporter's logger carries `component=bridge`.

`Run` logs `ingress status: reporter started` with `interval` and `state`, sends one report at once, and then:

- **On a change.** When `ReportChanged` signals, it builds the report and does nothing when its entries equal those of the last accepted report, compared member by member, target entries and `client_auth_enforced` included, with the `dial_age_seconds` of rules and targets and the `client_refusals` ignored. Otherwise it sends when at least 5 s (`ingressStatusChangeGap`) have passed since the last on-change send, and arms one timer for the rest of the 5 s when they have not; the timer builds, compares and sends the same way, with the entries as they are then. An on-change send restarts the interval. Only on-change sends count for the 5 s; the send at start and the tick sends do not.
- **On a tick.** It drops a pending change signal and the timer, and sends.
- **When `ctx` is done.** It returns nil and sends nothing.

The manager signals `ReportChanged` liberally, without blocking, and the reporter compares before it sends: at the end of every `Apply`, every certificate load and `Teardown`, when the ACME manager's issued hosts change, and when the record of a rule's last unit or of a target's last dial changes its outcome or reason. A moving dial age of a rule or a target alone triggers no report. A change of a rule's `client_auth_enforced` comes with an `Apply` and sends. A refused client signals nothing, and the comparison ignores `client_refusals`, so a new refusal and a moving refusal age send nothing alone: the next report carries them, the tick at the latest one interval later, as the contract requires, since a public port draws scanners. After a failed send the same holds, and the next tick carries the refusals.

`buildIngressStatusRequest` gives each target entry its own `dial_age_seconds`, computed as the rule entry's: floored, clamped to 0 for a dial after the report's time and to 2147483647 above that, and present exactly for `succeeded` and `failed`. It copies `ClientAuthEnforced`, and gives each refusal its `age_seconds` from the same helper, `ageSeconds`: the report's time minus the refusal's, in whole seconds, floored, clamped to 0 for a refusal after the report's time and to 2147483647 (`api.MaxIngressStatusRefusalAgeSeconds`) above that. An entry without refusals carries no `client_refusals`.

A manager that reports more than 1,024 rules has the first 1,024 sent, in order, and the reporter logs the Warn `ingress status: more rules than a report carries, reporting the first 1024` with `rules` once on entering that state.

The type carries five decisions:

- **The send at start.** The reporter sends at once, without waiting for a state pull, unlike the [relay status reporter](nat-relay.md#reporter), which waits for its reconcile handler: the relay's state comes from the pull, the ingress state from the configuration, which plexd has read by then. Because plexd reads the configuration once per start (it handles SIGTERM and SIGINT only), the send after each start is the report "on every change of its setting" that the contract asks for. That report carries no entries, because no pull is applied yet; the first `Apply` signals a change, and the entries follow at once.
- **The 5 s bound.** Dial outcomes follow public connections. Without the bound, a target that alternates between failing and answering would cost one request per flip.
- **No retry within a tick.** A failed send is not retried before the next tick. The last accepted report stays what it was, so the tick, or the next change, sends the state and the entries as they are then. An opt-out whose first send fails reaches the control plane at most one interval later, and the bridge is closed the whole time.
- **No shutdown report.** The state is sticky, and a stopped bridge keeps the state its configuration gives it, so the reporter sends nothing when `ctx` ends. Its rule entries read `stale` once its reports stop.
- **The report never gates serving.** A bridge serves as the pull says while a send fails or the control plane does not serve the operation, as the contract requires. The reporter only reads the ingress manager.

A bridge sends at most one report per 5 s on change and one per interval, each rule entry under 300 bytes, each target entry under 150 and each refusal entry under 60. 1,024 rules of eight targets and four refusal entries each therefore stay under 1.8 MB, within the control plane's cap of 2 MiB.

Step 17d of `plexd up` starts `bridge.NewIngressStatusReporter(statusInterval, identity.NodeID, client, cfg.Bridge.IngressOptedOut(), ingressRuleReports, logger)` in a goroutine under the shutdown `WaitGroup`, beside the relay status reporter, whenever bridge mode runs. `statusInterval` is `heartbeat.interval`. `ingressRuleReports` is the ingress manager while the bridge serves public ingress, and an untyped nil on a bridge that opts out, also when the desktop relay holds an ingress manager there: a nil `*IngressManager` in the interface would not compare equal to nil. The shutdown sequence needs no step of its own: the reporter ends with `ctx`.

### Answers

No answer stops the loop, and none touches the listeners:

| Answer | Reporter behavior |
|--------|-------------------|
| `200 OK` | Debug `ingress status: accepted` with `state`, `rules` (the number of entries sent) and `accepted_at` on every accepted send. Info `ingress status: reported` with `state` and `rules` for the first accepted send. After a not-served phase, one Info `ingress status: control plane accepts ingress status reports` |
| `404` with any code but `ingress_status_node_gone`, or `501 ingress_status_not_provisioned` | The control plane does not serve the report, as `api.IsIngressStatusNotServed` classifies it. Info `ingress status: control plane does not accept ingress status reports, retrying every interval` with `status` and `code`, once on entering that state. plexd keeps reporting every interval and keeps serving as the pull says |
| `404 ingress_status_node_gone` | The node was removed while the request ran. Warn `ingress status: rejected, this node was removed` with `code` on every send. It does not enter the not-served state |
| `api.ErrCredentialRefused` | Debug `ingress status: send failed` with `error`. The heartbeat parked the agent on a refused credential and names the cause once |
| Any error after `ctx` ended | Nothing, because that is the shutdown |
| Anything else, `400 malformed_ingress_status`, `400 invalid_ingress_status`, `413 ingress_status_body_too_large` and `context.DeadlineExceeded` included | Warn `ingress status: send failed` with `error`, on every send |

A control plane that predates `rules` answers `400 malformed_ingress_status` to every `enabled` report with entries, as an unknown member. plexd has no fallback: the control plane is upgraded before the agent, and the Warn names the code. A control plane that predates `targets` refuses them as an unknown member too, but its pull carries no `targets`, and plexd sends target entries only for a rule whose pull entry carried them, so it never sends them to such a control plane. The same holds for `client_auth_enforced` and `client_refusals`: a control plane that predates them sends no `client_auth`, and plexd sends both only for a rule whose pull entry carries it. The control plane caps the body at 2 MiB and answers a larger one with `413 ingress_status_body_too_large`.

### What the Control Plane Does

The control plane keeps the latest state per node and never ages it, so a bridge that reported `opted_out` and went offline stays opted out until it reports `enabled`. A report that repeats the stored state changes nothing. While a bridge's report reads `opted_out`, the control plane answers a create or an update of an ingress rule on its bridge Resource with `409 bridge_ingress_opted_out`. It keeps the rules stored before the opt-out and keeps delivering them in the `bridge.ingress` block with `enabled: true`. The opted-out bridge ignores them and logs the Warn `ingress: the control plane enables public ingress, but bridge.ingress_enabled is false`, and it serves them again once a restart without the opt-out makes it report `enabled`. A delete of a rule stays allowed. A bridge that never reported reads `not_reported` and accepts rules. A node reports only for itself, so a leaked NSK can block rule writes on its own bridge Resource and on no other. A control plane that predates the report answers `404`, and plexd keeps serving as the pull says.

Each report replaces the rule entries and the target entries of the one before, and the control plane dates each dial on its own clock, as the receive time minus `dial_age_seconds`. It derives each rule's status from the latest report; a bridge that has not reported for three heartbeat intervals has its rules read `stale`, and a rule the report does not name reads `not_reported`. It matches a target entry to a target of the rule by `node_id` and `port`, so the order of the entries does not matter, ignores an entry that names no target of its rule, and reads a target that no entry names as `not_reported`. A rule whose report shows a failed target while the rule's own `dial` did not fail reads `degraded`. A rule that requires a client certificate reads `client_auth_not_enforced` while its listening entry does not say `client_auth_enforced: true`, ahead of `certificate_not_ready`, `dial_failed` and `degraded`. The refusals are no facet: they change neither the rule's status nor its `changed_at`, and each report's `client_refusals` replace the refusals stored for the rule. See [Ingress status](https://github.com/plexsphere/plexsphere/blob/8c76f19ac2f2e93ea278bb0c97d213db3f80a039/docs/reference/api/plexd-agent-contract.md#ingress-status) in plexsphere's agent contract.

## SSE Event Handling

There are no ingress-specific SSE handlers. The control plane emits a single `bridge_config_updated` event with an opaque payload; `bridge.HandleBridgeConfigUpdated` dispatches it to `TriggerReconcile()`, and `IngressReconcileHandler` applies the block from the authoritative state snapshot. `node_secrets_updated` also only triggers a pull, whose `secrets` block reaches `IngressSecretInventoryHandler`.

## API Types

### IngressConfig

`api.BridgeSnapshot.Ingress`, present-but-nullable.

```go
type IngressConfig struct {
    // Enabled is the control plane's switch: a bridge serves Rules only when
    // it is true and its local configuration does not opt out. A block
    // without the member decodes to false and opens no public listener. The
    // control plane sends true on every block it delivers.
    Enabled bool          `json:"enabled"`
    Rules   []IngressRule `json:"rules"`
    // ACME is the account the block's acme rules share, the control plane's
    // NodeStateBridgeIngressACME. It is present exactly when a rule has mode acme.
    ACME *IngressACME `json:"acme,omitempty"`
}
```

`Enabled` carries no `omitempty`, so a zero `IngressConfig` marshals with `"enabled":false`.

### IngressACME

```go
type IngressACME struct {
    DirectoryURL string `json:"directory_url"`
    ContactEmail string `json:"contact_email,omitempty"`
}
```

### IngressRule

```go
type IngressRule struct {
    ID                    string             `json:"id"`
    Slug                  string             `json:"slug"`
    Protocol              string             `json:"protocol,omitempty"`
    ListenPort            int                `json:"listen_port"`
    Mode                  string             `json:"mode"`
    SNIHost               string             `json:"sni_host,omitempty"`
    Targets               []IngressTarget    `json:"targets,omitempty"`
    TargetNodeID          string             `json:"target_node_id"` // deprecated
    TargetAddress         string             `json:"target_address"` // deprecated
    TargetPort            int                `json:"target_port"`    // deprecated
    CertificateSecretName string             `json:"certificate_secret_name,omitempty"`
    Conditions            IngressConditions  `json:"conditions,omitzero"`
    StripPathPrefix       bool               `json:"strip_path_prefix,omitempty"`
    ClientAuth            *IngressClientAuth `json:"client_auth,omitempty"`
}

// IngressClientAuth is the client certificate requirement of an ingress rule,
// the control plane's BridgeIngressRuleClientAuthBundle: CABundle holds the
// rule's client authorities, 1 to 8 CA certificates as PEM CERTIFICATE
// blocks.
type IngressClientAuth struct {
    CABundle string `json:"ca_bundle"`
}

// IngressTarget is one target of an ingress rule, the control plane's
// NodeStateBridgeIngressRuleTarget: a target node, its mesh address, IPv4 or
// IPv6 without brackets, and a port on it.
type IngressTarget struct {
    NodeID  string `json:"node_id"`
    Address string `json:"address"`
    Port    int    `json:"port"`
}

// IngressConditions are the request conditions of an ingress rule, the
// control plane's NodeStateBridgeIngressConditions.
type IngressConditions struct {
    PathPrefix string                   `json:"path_prefix,omitempty"`
    Headers    []IngressHeaderCondition `json:"headers,omitempty"`
}

// IngressHeaderCondition is one header condition: a field of Name, a
// lowercase token, that carries exactly Value.
type IngressHeaderCondition struct {
    Name  string `json:"name"`
    Value string `json:"value"`
}

func (c IngressConditions) IsZero() bool
func (r IngressRule) Equal(o IngressRule) bool

const (
    IngressModePassthrough = "passthrough"
    IngressModeTerminate   = "terminate"
    IngressModeACME        = "acme"
)

const (
    IngressProtocolTCP = "tcp"
    IngressProtocolUDP = "udp"
)
```

`Protocol` is `IngressProtocolTCP` or `IngressProtocolUDP`. A rule of a control plane older than [plexsphere/plexsphere#1110](https://github.com/plexsphere/plexsphere/pull/1110) carries none and decodes to an empty `Protocol`, which `planIngress` sets to `tcp`. `ListenPort` is a TCP or a UDP port by `Protocol`.

`Targets` are the rule's targets, one to eight, in round-robin order, as a control plane since [plexsphere/plexsphere#1120](https://github.com/plexsphere/plexsphere/pull/1120) sends them. A rule of an earlier control plane carries none and marshals without the key, and an absent, `null` or empty member decodes to an empty `Targets`. `TargetNodeID`, `TargetAddress` and `TargetPort` name the rule's first target and are deprecated: a bridge reads them only when `Targets` is empty, and `planIngress` then makes them the rule's one target (see [The Listener Plan](#the-listener-plan)).

`Conditions` are the request conditions of a `terminate` or `acme` rule: a path prefix and up to 8 header conditions, which arrive in name order. `IsZero` reports a rule without conditions, one with no path prefix and no header, and `encoding/json` calls it for `omitzero`: a rule without conditions marshals without the key, and an absent, `null` or `{}` member, or one with `"headers": []`, decodes to a rule without conditions, as the contract defines it. `StripPathPrefix` marshals only when it is true.

`ClientAuth` is the client certificate requirement of a `terminate` or `acme` rule (see [Client Certificates](#client-certificates)). It is a pointer because presence is the requirement: an absent member and `null` decode to nil, which marshals without the key, and `{}` and `{"ca_bundle": ""}` decode to a non-nil value with an empty `CABundle`, which the bridge cannot build its authorities from. The state snapshot (`copyIngress`) clones each rule's `ClientAuth`, so a snapshot shares no pointer with the rule it was copied from.

The `Headers` and `Targets` slices rule out `==` on two rules, so the compiler refuses it. `Equal` compares two rules with `reflect.DeepEqual` and treats a nil and an empty `Conditions.Headers` as equal, and a nil and an empty `Targets`; the order of the headers and of the targets counts. `reflect.DeepEqual` follows the `ClientAuth` pointer: a nil and a non-nil `ClientAuth` differ, and two bundles compare by their text, so a bundle that differs in one byte or in the order of its blocks makes another rule, while equal texts behind different pointers are equal. `Apply` and `logRuleChanges` call it to tell an unchanged rule from a changed one, so a changed `protocol`, `targets`, `certificate_secret_name`, `conditions`, `strip_path_prefix` or `client_auth` is a changed rule. The manager remembers the `ingress rule not served` lines it logged by the rule's JSON (`newNotServedKey`), since a rule with header conditions is no map key.

### IngressInfo

Published as the `status.ingress` report entry, each field under its snake_case JSON name:

| Field | Type | Description |
|---|---|---|
| `Enabled` | `bool` | Whether the ingress manager is active and serves rules; a manager the desktop relay holds alone publishes no entry |
| `RuleCount` | `int` | The served rules, a `terminate` rule only while it has a certificate, and no rule with `client_ca_invalid` |
| `ConnectionCount` | `int` | The open client connections of the `tcp` rules, from accept to close, and the open flows of the `udp` rules, from open to close. A client connection of a host whose rules have conditions counts once however many requests it carries, and an upgraded one counts until it closes; the target connections of a rule's pool do not count. A flow carries the datagrams of one client address and port and the target's answers to them. A connection of the desktop relay's host counts until the bridge hands it to the relay |
| `ACMEEnabled` | `bool` | Whether the last `Apply` ended with an `acme` rule without a reason and `ACMEManager.Active()` is true; a rule that reads `listen_failed` does not count, nor does the desktop relay's host |

## Error Prefixes

| Source                                  | Prefix                                         |
|-----------------------------------------|------------------------------------------------|
| `IngressManager.Apply` (inactive)       | `bridge: ingress: manager is not active`       |
| `IngressManager.Apply` (listen)         | `bridge: ingress: listen on :<port>: `         |
| `IngressManager.Apply` (listen UDP)     | `bridge: ingress: listen on udp :<port>: `     |
| `IngressManager.Teardown` (close)       | `bridge: ingress: close listener <port>: `     |
| `IngressManager.SetDesktopRelayClaim` (host) | `bridge: ingress: desktop relay host "<host>" is no exact DNS name of two labels or more` |
| `IngressManager.SetDesktopRelayClaim` (port) | `bridge: ingress: desktop relay port <n> is not 1 to 65535` |
| `IngressManager.SetDesktopRelayClaim` (no `Accept`) | `bridge: ingress: desktop relay claim without Accept` |
| `IngressManager.SetDesktopRelayClaim` (inactive) | `bridge: ingress: manager is not active` |
| `IngressManager.SetDesktopRelayClaim` (listen) | `bridge: ingress: listen on :<port>: `  |
| `nodeSecretFetcher` (fetch)             | `fetch secret "<name>" version <v>: `          |
| `nodeSecretFetcher` (version)           | `fetch secret "<name>": asked for version <v>, got <w>` |
| `nodeSecretFetcher` (decrypt)           | `decrypt secret "<name>" version <v>: `        |
| `Config.Validate` (ACME directories)    | `bridge: config: acme_directory_urls: "<entry>" is not an absolute https URL` |

## Logging

All ingress log entries use `component=bridge`, the reporter's included. `bridge subsystem initialized`, which step 5e of `plexd up` logs, carries `ingress=false` on a bridge that opts out, and `desktop_relay` for the [desktop relay](desktop-relay.md#logging).

| Level   | Message                                  | Keys |
|---------|------------------------------------------|------|
| `Info`  | `public ingress: opted out by bridge.ingress_enabled, no public listener is opened` | (none); logged by step 5e of `plexd up` on a bridge with `bridge.ingress_enabled: false` and `bridge.desktop_relay_enabled: false` |
| `Info`  | `public ingress: opted out by bridge.ingress_enabled, no ingress rule is served, the desktop relay may open its TLS port` | `tls_port`; logged by step 5e of `plexd up` on a bridge with `bridge.ingress_enabled: false` and the desktop relay on |
| `Info`  | `ingress manager started`                | `max_rules`, `max_udp_flows`, `dial_timeout` |
| `Debug` | `ingress manager started for the desktop relay alone` | (none); logged by `Setup` instead of the line above on a bridge that opts out of public ingress |
| `Info`  | `ingress manager stopped`                | (none); at Debug on a bridge that opts out of public ingress |
| `Debug` | `ingress: bridge.ingress_enabled is false, the block is not served` | `rules`; an `Apply` on a bridge that opts out of public ingress, which `plexd up` does not call |
| `Info`  | `ingress listener opened`                | `listen_port`, `protocol` (`tcp` for a TCP listener, `udp` for the UDP socket of a `udp` rule) |
| `Info`  | `ingress listener closed`                | `listen_port`, `protocol`; for a UDP socket, logged once its read loop and the reply loops of its flows have ended |
| `Info`  | `ingress rule added`                     | `rule_id`, `slug`, `protocol`, `listen_port`, `mode`, `sni_host`, `targets` (the `address:port` of each target joined by `,`, in the order of `targets`), `path_prefix` (empty without one), `header_names` (the names of the header conditions joined by `,`, never a value), `strip_path_prefix`, `client_auth` (`true` when the rule carries `client_auth`; never the bundle) |
| `Info`  | `ingress rule updated`                   | the same; an id held before with another value |
| `Info`  | `ingress rule removed`                   | the same |
| `Warn`  | `ingress rule not served`                | `rule_id`, `slug`, `protocol`, `listen_port`, `reason`, `detail`; once per rule value and reason. For `client_ca_invalid` the detail names the check the bundle fails, never a byte of the bundle |
| `Warn`  | `ingress udp flow table full, closing the least recently active flow` | `rule_id`, `slug`, `listen_port`, `max_flows`, `evicted` (the flows evicted since the last such line); at most once per minute per UDP socket |
| `Info`  | `ingress certificate loaded`             | `secret`, `version`, `not_after` |
| `Warn`  | `ingress certificate not loaded`         | `secret`, `version`, `reason`, `error`, `serving_version` (0 when none); once per secret, version and reason |
| `Info`  | `ingress certificate dropped`            | `secret`, `version`, `reason` (`certificate_secret_not_listed` or `rule_removed`) |
| `Warn`  | `ingress certificate does not cover the rule's host` | `rule_id`, `slug`, `sni_host`, `secret`, `version` |
| `Warn`  | `ingress: the state pull carries rules but does not enable public ingress, closing every listener` | `rules`; once per change of the pulled `bridge` block |
| `Warn`  | `ingress: the control plane enables public ingress, but bridge.ingress_enabled is false` | `rules`; once per change of the pulled `bridge` block, on a bridge that opts out |
| `Info`  | `ingress status: reporter started`       | `interval`, `state` |
| `Info`  | `ingress status: reported`               | `state`, `rules`; logged for the first accepted send |
| `Info`  | `ingress status: control plane does not accept ingress status reports, retrying every interval` | `status`, `code`; logged on entering the not-served state only |
| `Info`  | `ingress status: control plane accepts ingress status reports` | (none); logged once after a not-served phase |
| `Warn`  | `ingress status: rejected, this node was removed` | `code`; logged on every send |
| `Warn`  | `ingress status: send failed`            | `error` |
| `Warn`  | `ingress status: more rules than a report carries, reporting the first 1024` | `rules`; once on entering that state |
| `Warn`  | `ingress: mesh ip is not an address, a policy-blocked dial is reported by its network error` | `mesh_ip`, `error`; logged by step 5e of `plexd up` |
| `Debug` | `ingress status: accepted`               | `state`, `rules`, `accepted_at` |
| `Debug` | `ingress status: send failed`            | `error`; logged instead of the Warn while the client holds a refused credential (`api.ErrCredentialRefused`) |
| `Debug` | `ingress connection closed`              | `listen_port`, `remote`, `server_name`, `reason` |
| `Debug` | `ingress client refused`                 | `listen_port`, `remote`, `server_name`, `rule_id` and `slug` of the host's lead route, `reason` (`no_certificate`, `unknown_authority`, `certificate_expired` or `certificate_invalid`), and for a chain that failed its verification `issuer`, `not_after` and `fingerprint_sha256` of the client's leaf; never its subject, though a self-signed leaf names itself as its issuer. A client that a rule with `client_auth` refused in the handshake (see [Client Certificates](#client-certificates)) |
| `Debug` | `ingress acme challenge answered`        | `server_name`, `remote`, `error` |
| `Debug` | `ingress request not forwarded`          | `listen_port`, `remote`, `server_name`, `status`, `reason` (`misdirected`, `bad_path`, `no_matching_rule`, `dial_failed` or `target_error`), `rule_id` and `slug` once a rule matched, `error` for a `502` or `504`; a request on a host whose rules have conditions that the bridge answered by itself (see [Answers of the Bridge](#answers-of-the-bridge)) |
| `Debug` | the messages of `net/http` and `net/http/httputil`, such as `httputil: ReverseProxy read error during body copy: <error>` | (none); the `ErrorLog` of the HTTP server and of each route's `httputil.ReverseProxy`, a `log.Logger` that writes each message to the bridge's logger at Debug (`debugLog`) |
| `Debug` | `ingress udp flow opened`                | `rule_id`, `listen_port`, `remote` |
| `Debug` | `ingress udp flow closed`                | `listen_port`, `remote`, `reason` (`idle`, `evicted`, `route_cancelled`, `read_failed`, `target_failed` or `listener_closed`) |
| `Debug` | `ingress datagram not forwarded`         | `listen_port`, `remote`, `error`; a send of a client's datagram that did not reach its target and left the target's dial record as it was, or whose flow was closed meanwhile |
| `Debug` | `ingress udp reply not forwarded`        | `listen_port`, `remote`, `error`; a datagram of the target whose write to the client failed |
| `Debug` | `ingress udp read failed`                | `listen_port`, `error`; a read of a `udp` rule's socket that failed for another reason than its close |
| `Error` | `bridge: ingress: listen failed`         | `listen_port`, `protocol`, `error`, and `hint` for a permission error below port 1024 |
| `Error` | `bridge: ingress: close listener failed` | `listen_port`, `error` |
| `Error` | `bridge: ingress: dial target failed`    | `rule_id`, `slug`, `protocol`, `target` (the `address:port` of the target dialled), `reason`, `error`; once per failed dial, so a unit that fails over writes one line per target that failed it. `reason` is absent for a dial whose route was cancelled meanwhile. For a `udp` rule only when the failure changed the target's dial record, so a client that keeps sending into a blocked target writes one line, not one per datagram |
| `Error` | `ingress reconcile: apply failed`        | `error` |

A rule logs `ingress rule not served` once: an `Apply` that leaves its value and reason unchanged logs nothing for it. The line carries the reasons of the plan. The flow lines of a `udp` rule are Debug, as `ingress connection closed`, `ingress client refused` and `ingress request not forwarded` are: a public port draws scanners. A forwarded request logs nothing. No line of the bridge carries a header value of a request or of a rule, nor a request's path or query: a header value can be a routing token, and a URL can hold a credential. No line carries a byte of a rule's `ca_bundle`, nor the subject of a client's certificate, which can name a person; a self-signed client leaf names itself as its issuer. The `ErrorLog` lines carry the text of `net/http` and `net/http/httputil`. A `terminate` rule's certificate state is logged by the `ingress certificate` lines instead. The ACME account's lines are listed in [ACME and SNI Routing](acme-sni.md#logging).

## Limits

The bridge sets no connection limit on a public TCP listener, and no idle timeout on a connection it forwards as bytes. A rule holds at most 8 targets (`maxIngressTargets`), and a target whose dial failed is passed over for 30 s (`ingressTargetHoldOut`); both are fixed by the contract. `bridge.ingress_dial_timeout` bounds each dial to a target, so a connection, request or client flow of a rule with n targets waits at most n times as long before a target takes it or the bridge ends it (see [Waiting for a Target](#waiting-for-a-target)). A `udp` rule holds at most `bridge.max_ingress_udp_flows` flows, 1024 by default, and closes the flow whose client sent least recently to make room for a new client. It closes a flow after 30 s without a datagram in either direction while the target has not answered, and after 120 s once it has (see [Forwarding Datagrams](#forwarding-datagrams)). The bridge sets no rate limit per client address and does not check that a client owns its source address: it answers a datagram's source address, as the published service would. The flow bound and the idle timeouts limit what a flood can hold. The bridge bounds the ClientHello peek, to 16 KiB and 5 s per connection, and the TLS handshake of a terminating rule, an ACME challenge or a client of the desktop relay's host, to 10 s (`ingressHandshakeTimeout`). For an `acme` rule the 10 s include the wait for a certificate that is still being issued; a client whose certificate is not ready by then is closed with `tls_handshake_failed`, and the issuance goes on in the background. The bounds of the ACME account's own requests are listed in [ACME and SNI Routing](acme-sni.md#limits).

A rule with `client_auth` holds at most 8 client authorities (`maxClientAuthorities`), and its refusal record at most four entries, one per reason. It costs one chain verification per handshake, which `crypto/x509` bounds at 100 signature checks (`maxChainSignatureChecks`) and the bridge at the 10 s of `ingressHandshakeTimeout`, and one parse of its bundle per `Apply`. A refusal costs one lock of the record of each rule of the host and one Debug line. The bridge sets no rate limit on refused clients.

The HTTP server of the hosts whose rules have conditions, and the transport of each rule with conditions, have these bounds:

| Bound | Value | Name |
| --- | --- | --- |
| The read of a request header, the server's `ReadHeaderTimeout` | 10 s | `ingressHTTPReadHeaderTimeout` |
| A client connection without a request, the server's `IdleTimeout` | 120 s | `ingressHTTPIdleTimeout` |
| A request header, the server's `MaxHeaderBytes`; `net/http` answers a larger one with `431` | 64 KiB | `ingressHTTPMaxHeaderBytes` |
| The idle connections a rule keeps to each of its targets, the transport's `MaxIdleConnsPerHost` | 32 | `ingressTargetMaxIdleConns` |
| An idle target connection, the transport's `IdleConnTimeout` | 90 s | `ingressTargetIdleConnTimeout` |

`net/http` applies `ReadHeaderTimeout` to each HTTP/1.1 request: a client that has not sent a whole request header by then is closed. Its HTTP/2 server does not apply it, and closes a connection without an open stream after `IdleTimeout`. A request body and a response have no size or time bound, as a forwarded connection has none. The bounds are constants with no configuration key. The manager holds the first two in its unexported fields `httpReadHeaderTimeout` and `httpIdleTimeout`, so that a test can shorten them before `Setup`.
