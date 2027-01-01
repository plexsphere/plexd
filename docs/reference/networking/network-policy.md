---
title: Network Policy Enforcement
package: internal/policy
feature: PXD-0008
---

# Network Policy Enforcement

The `internal/policy` package enforces network policies on mesh nodes. It translates the control plane's merged policy — a single `{revision_id, fingerprint, rules[]}` block on the `NodeStateSnapshot` envelope — into concrete firewall rules (nftables on Linux, pf on macOS, the Windows Filtering Platform on Windows) for packet-level enforcement.

The package integrates with `internal/reconcile` for periodic convergence and with `internal/api` for real-time SSE-driven policy updates and the [policy status report](#policy-status-report) it sends back to the control plane.

On a bridge that serves user access the package also holds each provider's devices to the `rules` of that provider. The [`DeviceEnforcer`](#deviceenforcer) does so, apart from the `Enforcer` of the policy block.

> **Peer membership is not a policy concern.** WireGuard peer visibility comes solely from the snapshot `peers` block, applied by `wireguard.ReconcileHandler`. The policy package no longer filters peers: node-ID rule matching and `FilterPeers` have been removed, and policy rules are CIDR-scoped rather than node-ID-scoped.

## Data Flow

![The control plane delivers the NodeStateSnapshot on the state pull, and its Policy member carries the merged block. The DispatchHandler hands the block to Enforcer.Sync. The Enforcer calls BuildFirewallRules of the PolicyEngine and gets FirewallRule entries back, then applies them with ApplyRules through the FirewallController, which is nftables, pf or WFP. Enforcer.Sync also leads to the StatusReporter, which reports to the control plane with PUT /v1/nodes/{node_id}/policy-status.](../../diagrams/networking-policy-data-flow.svg)

The merged policy flows from the control plane via `NodeStateSnapshot.Policy`. [`DispatchHandler`](#dispatchhandler) hands the block of every successful pull to [`Enforcer.Sync`](#sync), which compares it with its record of what the firewall holds and applies it when it is not the installed ruleset: the `PolicyEngine` converts its allow rules into `FirewallRule` entries, and the `Enforcer` applies them via the `FirewallController`. `Sync` records the outcome in the Enforcer's [`Status`](#status-and-changed): what it enforces, the block it applied, and the block its latest apply failed on, with the reason. A block it could not apply is applied again on the next pull. The [`StatusReporter`](#policy-status-report) sends that record, with the drop counters of the default deny, to the control plane, and the node API serves it as [`GET /v1/policies`](../core/nodeapi.md#get-v1-policies).

## Config

`Config` holds policy enforcement parameters.

| Field       | Type     | Default          | Description                              |
|-------------|----------|------------------|------------------------------------------|
| `Enabled`   | `*bool`  | `true` (nil)     | Whether policy enforcement is active     |
| `ChainName` | `string` | `plexd-mesh`     | Prefix of the three Linux base chains, `<ChainName>-input`, `<ChainName>-forward` and `<ChainName>-output`; the chain's comment line in the pf anchor on macOS, the prefix of the WFP filter names on Windows |
| `OpenHostFirewall` | `*bool` | `true` (nil) | Whether the Linux [host firewall guard](./host-firewall.md) opens the paths plexd forwards in a forward chain of the host firewall that drops them; with false it only logs and reports them. With `Enabled` false the guard opens nothing whatever this says. Read through `OpenHostFirewallEnabled()` |

```go
cfg := policy.Config{}
cfg.ApplyDefaults()  // ChainName="plexd-mesh"; Enabled stays nil
cfg.IsEnabled()      // true
cfg.OpenHostFirewallEnabled() // true; OpenHostFirewall stays nil
if err := cfg.Validate(); err != nil {
    log.Fatal(err)
}
```

### Enabled Is a Pointer

`Enabled` is a `*bool` and `ApplyDefaults` never writes to it: `nil` means unset, which `IsEnabled()` reads as enabled. Read the effective setting through `IsEnabled()`, never through the field.

The pointer is what keeps an operator's `enabled: false` distinguishable from an omitted key. Enforcement is the deny-by-default posture and a node that cannot install it aborts startup, so `enabled: false` is the only way to run a node without it — and defaulting a `false` back to `true` would swallow exactly that instruction.

`OpenHostFirewall` is a `*bool` for the same reason, and `OpenHostFirewallEnabled()` reads nil as enabled. An existing deployment sets nothing, so the switch is on after an upgrade, and an operator's `open_host_firewall: false` survives `ApplyDefaults` as written. `Validate` does not look at it.

### Validation Rules

| Field       | Rule                                | Error Message                                              |
|-------------|-------------------------------------|------------------------------------------------------------|
| `ChainName` | Must not be empty when `IsEnabled()`| `policy: config: ChainName must not be empty when enabled` |

Validation is skipped entirely when enforcement is disabled.

## FirewallRule

Describes a single iptables-style packet filter rule.

```go
type FirewallRule struct {
    Interface string // network interface name
    SrcIP     string // source IP (CIDR or single IP); "" matches every address
    DstIP     string // destination IP (CIDR or single IP); "" matches every address
    Port      int    // destination port (0 = any)
    PortTo    int    // inclusive end of a destination port range, 0 means single-Port match
    SrcPort   int    // source port (0 = any); tcp or udp only
    Protocol  string // "tcp", "udp", "icmp", or "" (any)
    Action    string // "allow" or "deny"
    LogTag    string // when set, the backend reports the connections the rule admits
}
```

`PortTo` carries the inclusive end of a destination port range, mapping to an nftables range match; `0` means a single-port match on `Port`.

`SrcPort` matches one source port, never a range, and `0` matches every source port. The engine sets none, because a policy rule names the ports of its destination only. The outbound allow of a [pinhole](#openpinhole) sets it, so that the allow matches only what plexd's own socket sends.

An address field holds a prefix or a single address, IPv4 or IPv6. The two fields of a rule name one family, and a rule with both empty matches both families. `0.0.0.0/0` and `::/0` match every address of their family and nothing of the other. The engine builds `allow` rules and one `deny`, the default deny, which carries no address. The Enforcer adds the two allows of every open [pinhole](#openpinhole) between the engine's rules and the default deny.

`LogTag`, when set, asks the backend to report each connection the rule admits, carrying the tag; see [Connection logging](#connection-logging). Only an allow carries one. The engine sets none: the `Enforcer` tags the rules with `log: true` when it applies them, and the [`DeviceEnforcer`](#deviceenforcer) those of a device rule set; see [Log tags and rule order](#log-tags-and-rule-order).

A [`DeviceFirewall`](#devicefirewall) holds a rule against what arrives on `Interface` alone. A `FirewallController` applies each rule in both directions: to what arrives on `Interface`, delivered to the node or forwarded through it, and to what the node's own sockets send over `Interface`. A rule matches by its addresses. The control plane compiles every authored rule for both ends (plexsphere/plexsphere#1056): the destination node gets a copy that names the source as sender, and the source node gets one that names itself. Each copy therefore matches one direction. `FirewallRule` has no direction field. The engine would need the node's own mesh address to tag a rule inbound or outbound, and it does not receive that address.

### Validation Rules

| Field      | Rule                                          | Error Message                                                    |
|------------|-----------------------------------------------|------------------------------------------------------------------|
| `Action`   | Must be `"allow"` or `"deny"`                 | `policy: firewall rule: invalid action "..."`                    |
| `Port`     | Must be 0–65535                               | `policy: firewall rule: invalid port N`                          |
| `Protocol` | Must be `""`, `"tcp"`, `"udp"`, or `"icmp"`   | `policy: firewall rule: invalid protocol "..."`                  |
| `Port`     | Requires `tcp`/`udp` if > 0                   | `policy: firewall rule: port N requires protocol tcp or udp`     |
| `PortTo`   | Requires a start port and `Port ≤ PortTo ≤ 65535` | `policy: firewall rule: port range end N requires a start port` / `... invalid port range end N` |
| `SrcPort`  | Must be 0–65535                               | `policy: firewall rule: invalid source port N`                   |
| `SrcPort`  | Requires `tcp`/`udp` if > 0                   | `policy: firewall rule: source port N requires protocol tcp or udp` |
| `SrcIP`, `DstIP` | Empty, or a prefix or address without a zone | `policy: firewall rule: invalid IP address "..."`          |
| `SrcIP`, `DstIP` | Not an IPv4-mapped IPv6 address such as `::ffff:10.0.0.1` | `policy: firewall rule: IPv4-mapped IPv6 address "..."` |
| `SrcIP`, `DstIP` | Both of one family when both are set  | `policy: firewall rule: source "..." and destination "..." differ in address family` |
| `Protocol` | `icmp` needs an address, which chooses between ICMP and ICMPv6 | `policy: firewall rule: protocol icmp needs an address to choose between ICMP and ICMPv6` |
| `LogTag`   | Only on an `allow`                            | `policy: firewall rule: log tag on a "deny" rule`                |
| `LogTag`   | At most 64 bytes, which keeps it inside the 127-byte prefix of an nftables log expression | `policy: firewall rule: log tag "..." longer than 64 bytes` |

Every backend parses the addresses with the same function, `parseRuleAddr`, so a rejected address reads the same on Linux, macOS and Windows.

## FirewallController

Interface abstracting OS-level packet filter operations. The package has three implementations, one per platform: [`NftablesController`](./nftables-firewall.md) on Linux, and [`PFController` and `WFPController`](./pf-wfp-firewall.md) on macOS and Windows.

```go
type FirewallController interface {
    Probe() error
    EnsureChain(chain string) error
    ApplyRules(chain string, rules []FirewallRule) error
    FlushChain(chain string) error
    DeleteChain(chain string) error
}
```

| Method        | Description                                              |
|---------------|----------------------------------------------------------|
| `Probe`       | Reports whether the backend is usable, without changing kernel state |
| `EnsureChain` | Creates the named chain if it does not already exist     |
| `ApplyRules`  | Replaces all rules in the named chain atomically, for traffic in both directions: what arrives on a rule's interface and what the node itself sends over it |
| `FlushChain`  | Removes all rules from the named chain                   |
| `DeleteChain` | Deletes the named chain; idempotent on non-existent chain|

### ConnReporter

A backend that can report the connections its logged rules admit also implements `ConnReporter`. The Linux, macOS and Windows backends all do; see [Per platform](#per-platform) for what each one reads. `NewEnforcer` hands such a backend the Enforcer's `ConnLogger` as its sink, and the backend's reader hands the sink one `ConnEvent` per connection.

```go
type ConnReporter interface {
    SetConnSink(sink ConnSink)
}

type ConnSink interface {
    Event(ev ConnEvent)
    Lost(n int) // records the reader knows it missed
}

type ConnEvent struct {
    Tag              string  // the LogTag of the rule that admitted the connection
    Dir              ConnDir // ConnIn, ConnOut or ConnForward
    Src, Dst         netip.Addr
    Protocol         uint8   // the IP protocol number
    SrcPort, DstPort uint16  // 0 unless Protocol is TCP or UDP
}
```

`ConnDir.String()` returns `in`, `out` and `forward`. When a reader cannot start, the backend installs the rules without their tags; see [When logging is unavailable](#when-logging-is-unavailable).

`RelayProbePort` is 9, the UDP port of plexd's [relay liveness probe](./wireguard.md#relay-liveness-probe). Every backend lets the node send UDP to this port over the mesh interface without a rule, ahead of the policy rules. Any local process can do so, to any address the mesh routes, and the receiving node's inbound rules still apply. Without the exemption a narrow policy would fail every probe send, and plexd would notice a dead relay only once the handshake went stale.

`RTTProbePort` is 7911, the UDP port of plexd's [round-trip probe](./wireguard.md#round-trip-probe). Every backend passes UDP to this port over the mesh interface without a rule, ahead of the policy rules, in both directions: what the node sends to the port and what arrives for the node on it, never what the node forwards. Any local process on a peer can therefore send UDP to port 7911 of any node, where it reaches the socket that holds the port on the mesh address, which is plexd's. One socket sends the probes and answers the peers' probes, so a probe and its answer both travel from port 7911 to port 7911, and one rule shape covers both directions on a backend that keeps no state too. Without the exemption the default deny would drop every probe at the receiver under a policy that does not name the port, and no node would report a round-trip time. `internal/wireguard` keeps its own `RTTProbePort`, and `TestRTTProbePortIsPolicyExempt` fails when the two differ.

### DropCounter

A backend that counts what its default deny drops also implements `DropCounter`. The Enforcer reads the counts through it for the [policy status report](#policy-status-report).

```go
type DropCounter interface {
    DropCounts(chain string) (packets, bytes uint64, err error)
}
```

`DropCounts` returns the packets and bytes the deny rules of `chain` dropped since the chain was last loaded. The engine's only deny is the default deny, and a backend leaves the drops of its [transit rules](#transitcontroller) and of the [device rules](#devicefirewall) out, so that is what the default deny dropped. Every apply loads the chain anew, so the counts start from 0 at every install, the apply that opens or closes a [pinhole](#openpinhole) included.

| Platform | Backend | Counts |
|---|---|---|
| Linux | `NftablesController` | The counters of every rule ending in a drop verdict in the input, forward and output chain, the transit rules left out; see [DropCounts](./nftables-firewall.md#dropcounts) |
| macOS | `PFController` | The packets and bytes `pfctl -a com.apple/plexd -sl` prints for the label `plexd-default-deny`, which the two `block` lines of the default deny carry; see [Drop counters](./pf-wfp-firewall.md#drop-counters) |
| Windows | `WFPController` | Does not implement `DropCounter`: WFP keeps no per-filter counters, and its drop events carry no byte count. A Windows node reports no drops; see [Drop counters on Windows](./pf-wfp-firewall.md#drop-counters-on-windows) |

### TransitController

A backend that can decide, ahead of the rules, what arrives on an interface and leaves through it also implements `TransitController`. On the mesh interface that is a packet one peer sends to another through this node, which a border Node of an Area forwards and every other node that applies Areas does not (see [Forwarding on a border Node](./wireguard.md#forwarding-on-a-border-node)).

```go
type TransitMode int

const (
    TransitUnset   TransitMode = iota // as before Areas: the rules decide
    TransitForward                    // pass mesh to mesh ahead of the rules
    TransitBlock                      // drop mesh to mesh ahead of the rules
)

type TransitController interface {
    SetTransit(iface string, mode TransitMode) // takes effect with the next ApplyRules
}
```

`SetTransit` only records the mode of an interface, and the chains change with the next `ApplyRules`, which [`Enforcer.SetTransit`](#settransit) runs right after. The zero value, `TransitUnset`, renders the chains as a plexd before Areas did.

| Platform | Backend | Transit rules |
|---|---|---|
| Linux | `NftablesController` | The accept or the drop in the forward chain and the drop of ICMP redirects in the output chain, behind the guard; see [Transit Rules](./nftables-firewall.md#transit-rules) |
| macOS | `PFController` | Does not implement `TransitController`; see [What the rules govern](./pf-wfp-firewall.md#what-the-rules-govern) |
| Windows | `WFPController` | Does not implement `TransitController` either |

### DeviceFirewall

A backend that can hold the devices of a user access provider to the provider's rules implements `DeviceFirewall`. The [`DeviceEnforcer`](#deviceenforcer) hands it one rule set for each interface the devices of a provider arrive on.

```go
type DeviceRuleset struct {
    Interface     string         // the provider's interface
    MeshInterface string         // the mesh interface
    MeshPrefix    netip.Prefix   // masked; the bridge's mesh address lies in it
    Sources       netip.Prefix   // the address pool; the zero prefix for a vendor provider
    Rules         []FirewallRule // allows only; the backend drops the rest
    Fresh         bool           // no rule set judged the interface until now
}

type DeviceFirewall interface {
    ApplyDeviceRules(rs DeviceRuleset) error
    KeepDeviceRules(ifaces []string) error
}
```

| Method | Description |
|---|---|
| `ApplyDeviceRules` | Replaces the rule set of `rs.Interface` whole. After an error the old or the new rule set is in force, never a mix |
| `KeepDeviceRules` | Removes every rule set whose interface is not in `ifaces`, those an earlier process left included, unless the start of plexd has already removed them, as on macOS. After an error any of these may still stand. The rule sets of `ifaces` stay as they are either way |

Both interface names are the operating system's, `utunN` on macOS. A rule set judges two kinds of packets that arrive on `Interface`: those that leave through `MeshInterface`, and those for the bridge's own mesh address. A packet a rule allows passes, so do the replies to a connection the other side opened, and everything else of these two kinds is dropped. What a device sends to another device, or to the host's address on the provider's interface, is not judged. A rule set stays in force until one of the two methods replaces or removes it, also while its interface is gone. `Fresh` says that a connection may have been opened toward the devices while nothing judged their replies. On Linux the backend then ends such connections (see [Stray TCP segments](./nftables-firewall.md#stray-tcp-segments)), and the other two backends do not read it.

| Platform | Backend | Where it judges |
|---|---|---|
| Linux | `NftablesController` | In three chains per interface in the table `inet plexd-devices`, which also drop [stray TCP segments](./nftables-firewall.md#stray-tcp-segments) on their way to a device; see [Device rules](./nftables-firewall.md#device-rules) |
| macOS | `PFController` | In a block of lines per interface in the anchor `com.apple/plexd`; see [Device rules](./pf-wfp-firewall.md#device-rules) |
| Windows | `wireguard.MeshRewriter` | In plexd's own process, before Windows gets the packet; see [Device rules](./wireguard.md#device-rules). `WFPController` does not implement `DeviceFirewall` |

`plexd up` picks the backend through `newDeviceFirewall`, which returns nil on any other platform. Without a backend plexd applies no device rule.

## PolicyEngine

Translates the merged policy's rules into concrete firewall rules for the local node.

### Constructor

```go
func NewPolicyEngine(logger *slog.Logger) *PolicyEngine
```

Logger is tagged with `component=policy`.

### BuildFirewallRules

```go
func (e *PolicyEngine) BuildFirewallRules(rules []api.PolicyRule, iface string) ([]FirewallRule, error)
```

Converts the merged policy's `api.PolicyRule` entries into concrete `FirewallRule` entries for the local node. A rule is `{protocol, source_cidr, destination_cidr, ports?, log?}`:

```json
{ "protocol": "tcp", "source_cidr": "10.99.0.2/32", "destination_cidr": "10.99.0.1/32", "ports": { "from": 5432, "to": 5432 }, "log": true }
```

Every rule is an allow, and rule order carries no meaning: a packet passes when any rule allows it, and the default deny appended last drops the rest. The CIDR fields map directly to `SrcIP`/`DstIP`, the `{from, to}` port range maps to `Port`/`PortTo` (a single port when `from == to`), and every rule becomes a `FirewallRule` with `Action: "allow"`.

- **Legacy `action`**: the key is not part of the format. A rule without it, or with `action: "allow"`, passes. Any other value, `""` included, returns `policy: rule <i>: unsupported action "<value>"`. Since plexsphere/plexsphere#1056 the control plane sends `action: "allow"` on every rule, so a node on this release works against it, and a control plane older than that cannot have a deny enforced as an allow.
- **Protocol**: `tcp`, `udp`, and `icmp` are kept; `any` maps to `""` (match all); any other value returns `policy: rule <i>: unsupported protocol "<value>"`. `icmp` in an IPv6 rule means ICMPv6.
- **Addresses**: `source_cidr` and `destination_cidr` are both required, in prefix notation, IPv4 or IPv6, and of one family. `0.0.0.0/0` is every IPv4 address and `::/0` every IPv6 address. The engine rejects an empty value with `address is empty`, a value that is not a prefix, such as `10.0.0.1` without a prefix length, with `invalid address "<value>": <parse error>`, and an IPv4-mapped IPv6 prefix such as `::ffff:10.0.0.1/128` with `IPv4-mapped IPv6 address "<value>"`. Each reads `policy: rule <i>: source_cidr: policy: firewall rule: <text>`, or the same with `destination_cidr`. Two families return `policy: rule <i>: source_cidr "<value>" and destination_cidr "<value>" differ in address family`.
- **Ports**: valid only for `tcp`/`udp`. `ports` on `icmp` or `any` returns `policy: rule <i>: ports set on portless protocol "<value>"`, and a range outside 1–65535 or with `to < from` returns `policy: rule <i>: port range <from>-<to> out of bounds`.
- **Log**: `log: true` asks for the rule's traffic to be logged. Absent and `false` mean the same. The engine translates a logged rule like any other and sets no `LogTag`. The `Enforcer` tags the rule when it applies the ruleset, and plexd then writes one line for each connection the rule allows; see [Connection logging](#connection-logging).
- **Default deny**: `FirewallRule{Interface: iface, Action: "deny"}` with both addresses empty is always appended as the last rule, including when `rules` is empty or `nil`. Without addresses it covers IPv4 and IPv6, on every backend.

One untranslatable rule rejects the whole revision. The engine returns the error, `ApplyFirewallRules` wraps it in `ErrInvalidRuleset`, and the node keeps the ruleset it enforces, reports the revision as rejected, and tries it again on every pull (see [Error Handling](#error-handling)). Skipping only that rule would merely narrow an allow-only ruleset, but the node would then enforce a ruleset that matches no revision, and a revision is either applied or rejected (plexsphere/plexd#177). A device rule set with one untranslatable rule is refused whole as well, but the provider goes down instead of keeping the rules before it; see [Translation](#translation).

A plexd before this release rejects every rule of this format with `unsupported action ""` and keeps its previous ruleset.

## Enforcer

Combines a `PolicyEngine` with a `FirewallController` to enforce policies on the local node.

### Constructor

```go
func NewEnforcer(
    engine *PolicyEngine,
    firewall FirewallController,
    cfg Config,
    logger *slog.Logger,
) *Enforcer
```

- Applies config defaults via `cfg.ApplyDefaults()`
- `firewall` may be `nil` — `ApplyFirewallRules` is a no-op in that case, and `Sync` records the enforcement `unavailable`
- Builds the Enforcer's `ConnLogger` from `logger`. When `firewall` implements [`ConnReporter`](#connreporter), it calls `SetConnSink` with that logger once

### Methods

| Method              | Signature                                                     | Description                                                        |
|---------------------|---------------------------------------------------------------|-------------------------------------------------------------------|
| `Preflight`         | `() error`                                                    | Probes the firewall backend without changing kernel state; no-op when disabled or nil firewall |
| `ApplyFirewallRules` | `(policy *api.PolicySnapshot, iface string) (bool, error)`   | Builds and applies rules; no-op when disabled or nil firewall. A `nil` policy yields the default-deny-only ruleset. The `bool` reports whether the ruleset actually reached the kernel. On success it records `policy` as the ruleset the backend holds |
| `Sync`              | `(desired *api.PolicySnapshot, iface string)`                 | Brings the firewall to the policy block of a pull and records the outcome; see [Sync](#sync) |
| `Withdraw`          | `(iface string) error`                                        | Installs the default deny alone and forgets every pull's block, for a node whose desired state passed its maximum age; see [Withdraw](#withdraw) |
| `SetTransit`        | `(iface string, mode TransitMode) error`                      | Sets what the firewall does, ahead of the rules, with a packet that arrives on `iface` and leaves through it, and applies the installed ruleset again; see [SetTransit](#settransit) |
| `OpenPinhole`       | `(p Pinhole) (close func(), err error)`                       | Adds two UDP allows between one socket of plexd's and one peer ahead of the default deny and applies the installed ruleset again; `close` removes them; see [OpenPinhole](#openpinhole) |
| `Status`            | `() Status`                                                   | A deep copy of the Enforcer's record; the zero `Status` before the first `Sync`; see [Status and Changed](#status-and-changed) |
| `Changed`           | `() <-chan struct{}`                                          | A channel of capacity 1 that `Sync` signals when the reported state moves |
| `DropCounts`        | `() (packets, bytes uint64, ok bool)`                         | What the installed ruleset's default deny dropped since it was installed; see [DropCounts](#dropcounts) |
| `Teardown`          | `() error`                                                    | Flushes and deletes firewall chain; safe with nil firewall. Clears the record of the installed and the applied ruleset, forgets every open pinhole, and closes the Enforcer: a later `Sync`, `ApplyFirewallRules` or `OpenPinhole` touches the backend no more |
| `ConnLogger`        | `() *ConnLogger`                                              | The logger that writes a line for each connection a logged rule admits, which the [`DeviceEnforcer`](#deviceenforcer) shares; see [Connection logging](#connection-logging) |
| `AdmitsTCPDial`     | `(src netip.Addr, dst netip.AddrPort) (admitted, enforced bool)` | Whether the ruleset the backend holds lets a socket of the node send TCP from `src`, the node's mesh address, to `dst`; see below |
| `AdmitsUDPDial`     | `(src netip.Addr, dst netip.AddrPort) (admitted, enforced bool)` | Whether the ruleset the backend holds lets a socket of the node send UDP datagrams from `src`, the node's mesh address, to `dst`; see below |

The `bool` exists so callers cannot log an enforcement that never happened: both no-op paths return `(false, nil)`, which is indistinguishable from a successful apply on the error value alone.

Before the backend gets the rules, `ApplyFirewallRules` tags the logged ones and moves them ahead of the others; see [Log tags and rule order](#log-tags-and-rule-order).

`Sync`, `Withdraw`, `ApplyFirewallRules`, `SetTransit`, `OpenPinhole` and the close it returns, `Teardown` and `DropCounts` hold one lock across their backend calls, so the record always describes what the backend holds, and `Status` reads it under the same lock.

`AdmitsTCPDial` and `AdmitsUDPDial` enforce nothing: the kernel does. They answer from the rule list of the last apply the backend accepted, which `ApplyFirewallRules` keeps beside the policy it records, so a refused apply leaves the answer of the ruleset still in force, and a pull that `Sync` adopts without a kernel call carries the same fingerprint and so the same rules. `AdmitsTCPDial` returns `admitted` when one `allow` rule matches `ConnEvent{Src: src, Dst: dst.Addr(), Protocol: tcp, DstPort: dst.Port()}`, and `AdmitsUDPDial` when one matches the same event with `Protocol: udp`, as the connection logger matches an event. A `tcp` rule therefore admits no UDP dial and a `udp` rule no TCP dial, and a rule for every protocol, which a policy rule with protocol `any` compiles to, admits both. A rule with a `SrcPort`, such as the outbound allow of a pinhole, admits no dial of either protocol, because a dial has no source port before it is made. The default deny alone, which the startup baseline and a pull with `policy: null` install, admits nothing. `enforced` is false, and `admitted` true, while enforcement is disabled, no backend exists, no ruleset is installed, or the Enforcer is closed. The two share one unexported helper. The bridge's ingress manager asks `AdmitsTCPDial` after a dial to the target of a `tcp` ingress rule failed, and `AdmitsUDPDial` after a send to the target of a `udp` rule failed, to report the dial as `policy_denied` (see [Rule Entries](../bridge/public-ingress.md#rule-entries)). On macOS the time server asks `AdmitsUDPDial` before each query to an NTP server on the mesh, to open a [pinhole](#openpinhole) for the answer only while the policy admits the query.

### Preflight

`plexd up` calls `Preflight` before it registers, and aborts startup on an error.

The check exists because the baseline install is fatal but happens *after* registration, which spends a redemption of the bootstrap token and persists the identity the control plane hands back. Without it, a node that can never install a chain claims an identity it will never use and then crash-loops on the same step; where `data_dir` is ephemeral, the restart has no identity to reload, and may have no token left to register with (plexd removed or emptied its token file) or one its BootstrapToken policy no longer admits.

`Preflight` mirrors the no-op paths of `ApplyFirewallRules` exactly — with enforcement disabled or no backend compiled in there is no enforcement to be unable to perform — and it never mutates kernel state, so a node that goes on to fail startup for another reason leaves nothing behind.

### Sync

```go
func (e *Enforcer) Sync(desired *api.PolicySnapshot, iface string)
```

[`DispatchHandler`](#dispatchhandler) calls `Sync` with the policy block of every successful pull, `nil` for a pull with `policy: null`. `Sync` brings the firewall to that block and records the outcome. It compares the block with the policy the backend holds, which `ApplyFirewallRules` records on every successful apply, `nil` standing for the default deny alone. It decides in this order:

1. It stores a copy of `desired` as `Received` and sets `Synced`.
2. With enforcement disabled (`policy.enabled: false`) it records the enforcement `disabled`, and without a firewall backend `unavailable`. Either way it clears the applied and the rejected block and touches nothing else. Otherwise the enforcement is `enforcing`.
3. When a ruleset is installed and `desired` is the same block, both `nil` or both with the same non-empty fingerprint, it makes no kernel call. It records `desired` as applied and clears the rejection. This is how a first pull with `policy: null` is recorded as applied over the startup baseline, and how a pull that changes only `revision_id` or `revisions` under an unchanged fingerprint is adopted. The `ConnLogger` is not told, so connection lines keep the `revision_id` of the install they came from. After the opening or the close of a pinhole failed to apply, it applies the same block again first, on every pull until an apply succeeds, and adopts the block whatever that apply's outcome; see [OpenPinhole](#openpinhole).
4. When nothing is installed and `desired` is `nil`, it does nothing. That is the node whose startup skipped the baseline because no interface carried the mesh address under the mesh name.
5. Otherwise it calls `ApplyFirewallRules(desired, iface)`. A block without a fingerprint is never the installed one, so it reaches this step on every pull and logs `policy snapshot carries no fingerprint, ruleset rebuilds every cycle` at Warn with `revision_id`.
6. On success it records `desired` as applied, clears the rejection, and logs `policy ruleset applied` at Info with `revision_id`, `fingerprint` and `rules`, the rule count.
7. On failure the applied block stays: every backend replaces its chains whole or leaves them as they were. A block with a fingerprint becomes `Rejected`, with `rejectionReason(err)` as `Reason`. `Attempts` counts up while the fingerprint and the reason repeat, and restarts at 1 otherwise. A `nil` block or one without a fingerprint cannot be named in the policy status report, so its failure clears `Rejected` instead.

A ruleset the engine refuses and a failure of the backend are both recorded as a rejection, with plexd's error text as the reason. The first failure of a fingerprint and reason logs at Error, and every repeat logs `policy revision still rejected` at Debug; see [Error Handling](#error-handling).

DECISION: the retry is the next pull. `Sync` runs on every successful pull, every `reconcile.interval` (60 s by default) and on every trigger, and a block that is not installed is applied again each time. There is no backoff: a ruleset the engine refuses costs one pass over its rules and no kernel call, and a backend failure was retried every cycle when the apply ran as a reconcile handler.

At start, before the first pull, the restore of the [stored state](../core/reconciliation.md#stored-state) hands the stored block to the dispatch handler and so to `Sync`, as a pull would. The restored ruleset is then the installed one, and the first pull that carries the same block makes no kernel call.

`rejectionReason(err)` makes the error text fit the report's `reason`, which the contract bounds to 1 to 1024 bytes of UTF-8 without control characters. Invalid UTF-8 becomes U+FFFD, every rune from U+0000 to U+001F and U+007F becomes a space, the text is trimmed and cut to at most 1024 bytes on a rune boundary, and an error that leaves nothing reads `apply failed`.

### Withdraw

```go
func (e *Enforcer) Withdraw(iface string) error
```

The reconciler calls `Withdraw` through its withdraw handler when the node's last successful pull grows older than the maximum age the control plane set with `state_freshness` (see [Withdrawal](../core/reconciliation.md#withdrawal)). It installs the default deny alone, as `ApplyFirewallRules(nil, iface)` does, then resets `Status` to the zero `Status`, the state before the first `Sync`, forgets the last failure it logged, so the next one logs at Error again, and logs `policy ruleset withdrawn` at Info. With enforcement disabled or no backend it calls no backend and resets `Status` all the same. A backend error is returned as `policy: withdraw: policy: enforce: ...` and leaves the ruleset and `Status` as they were; the reconciler keeps the withdrawal pending and calls `Withdraw` again on every cycle whose pull fails. A closed Enforcer returns nil and touches nothing.

After a withdrawal `Synced` is false, so the status reporter sends nothing (see [When a report is sent](#when-a-report-is-sent)) and no report claims an applied ruleset, and `GET /v1/policies` answers as before the first pull. `Withdraw` signals no `Changed`. The next pull's `Sync` is a first one: it sets `Synced`, signals `Changed`, and applies the pull's block over the default deny. A pull with `policy: null` finds the default deny installed and is recorded as applied with no kernel call.

The default deny that `Withdraw` installs keeps the transit rules of the mode the Enforcer holds (see [SetTransit](#settransit)) and the allows of the open pinholes (see [OpenPinhole](#openpinhole)), and the withdrawal then hands the reconcile handlers a snapshot without an `area` block, whose handler sets the mode back to `TransitUnset`.

### SetTransit

```go
func (e *Enforcer) SetTransit(iface string, mode TransitMode) error
```

The [Area forwarder](./wireguard.md#forwarding-on-a-border-node) calls `SetTransit` to set what the firewall does, ahead of the rules, with a packet that arrives on `iface` and leaves through it: a packet one mesh peer sends to another through this node. `iface` is the interface the rules are built for, the one `Sync`, `ApplyFirewallRules` and `Withdraw` take.

1. A closed Enforcer and the mode it already holds for `iface` return nil and touch nothing.
2. With enforcement disabled (`policy.enabled: false`), without a firewall backend, or with a backend that is no [`TransitController`](#transitcontroller), it records the mode and returns nil without a backend call: plexd installs no rule there that could carry it.
3. Otherwise it hands the mode to the backend's `SetTransit` and, when a ruleset is installed, applies that ruleset again, so the kernel holds the mode when `SetTransit` returns. Without an installed ruleset the next apply carries it.
4. A failed apply hands the backend the old mode back, leaves the mode the Enforcer holds as it was and returns `policy: transit: <cause>`, so the next call with the new mode applies again. The chains stay as they were, because every backend replaces a chain whole or leaves it.

The backend keeps the mode, so every later `Sync`, `ApplyFirewallRules` and `Withdraw` keeps the transit rules of the mode held. The apply `SetTransit` runs is an install like any other, which restarts the drop counts, and it changes nothing that `Status` reports.

### OpenPinhole

```go
type Pinhole struct {
    Interface string         // the interface the policy's rules are built for: the OS name of the WireGuard interface, utunN on macOS
    Local     netip.AddrPort // plexd's own socket, its address and port
    Remote    netip.Addr     // the one peer
}

func (e *Enforcer) OpenPinhole(p Pinhole) (close func(), err error)
```

A pinhole opens the mesh firewall for UDP between one socket of plexd's and one peer, in both directions, until its `close` runs. The relayed path of a desktop stream needs it: the control plane compiles no policy rule for the leg between a bridge's relay and the Node, and the default deny would drop that leg. There is no fixed port and no standing exemption. On macOS the answer of an NTP server on the mesh needs one too, because the anchor keeps no state for UDP. Three callers open pinholes:

- On a bridge, the [desktop relay](../bridge/desktop-relay.md#pinholes-on-the-bridge) opens one per allocation, from the allocation's relayed socket on the bridge's mesh address toward the Node the allocation reaches, and closes it with the allocation.
- On a Linux Node, a desktop attach that offers the relayed path opens one from its socket on the mesh address toward each offered bridge whose mesh address it knows, and closes them when the stream ends; see [Desktop Sessions](../desktop/desktop-sessions.md#ports-and-traffic).
- On macOS, the [time server](./time-server.md#servers-on-the-mesh) opens one for each NTP server on the mesh it asks, from the socket of its queries toward that server, while the policy admits the query. It closes the pinhole with the socket or before the first query the policy no longer admits.

`plexd up` passes the OS name of the WireGuard interface as `Interface`, the name the policy's rules are built for.

A pinhole is two allows, both for `udp` on `Interface`:

| Allow | `SrcIP` | `DstIP` | `SrcPort` | `Port` |
|---|---|---|---|---|
| in | `Remote` | the address of `Local` | any | the port of `Local` |
| out | the address of `Local` | `Remote` | the port of `Local` | any |

A pinhole names no remote port. On the bridge, TURN permissions are per address (RFC 8656 section 9), so the Node's port is unknown when the allocation is made, and on the Node the port of the bridge's relayed socket is known only from the viewer's candidates. An NTP server answers from port 123, but its pinhole opens the same way. The local socket is plexd's own, so no other process can use the opening.

Every apply inserts the allows between the policy's rules and the default deny: the inbound allows of all pinholes first, in the order the pinholes were opened, then the outbound allows in the same order. The inbound allows name no source port, so on Linux they join the policy's trailing run of [set rules](./nftables-firewall.md#rule-sets), and a mesh packet costs a set lookup however many pinholes are open. Each outbound allow names a source port, which no set key holds, so it stays a rule of its own.

`OpenPinhole` decides in this order:

1. With enforcement disabled (`policy.enabled: false`), without a firewall backend, or on a closed Enforcer, it makes no backend call, holds nothing, and returns a `close` that does nothing and a nil error, whatever `p` holds. Such a node has no default deny to open, so it logs no pinhole failure.
2. It unmaps an IPv4-mapped address in `Local` and `Remote`, since a socket bound to an IPv4 address may report its address mapped.
3. It refuses a pinhole that would open more than one socket toward one peer: an empty `Interface`, an invalid or unspecified address, and local port 0, which as a rule's port means every port. It refuses what `FirewallRule.Validate` refuses of the two allows as well, such as a local and a remote address of different families.
4. While a ruleset is installed, it refuses a pinhole whose `Interface` is not the interface that ruleset was built for.
5. It holds the pinhole. While a ruleset is installed, it applies that ruleset again with the pinhole's allows. A failed apply returns its error and holds nothing, but the backend may hold the pinhole's allows all the same: WFP adds the new filters before it deletes the old ones, and when the delete fails the new filters stay installed. So a failed opening, like a failed close, marks the pinholes stale: the next apply that succeeds removes the allows, and until then [`Sync`](#sync) applies even the block that is installed, on every pull. Without an installed ruleset it makes no backend call, and the first apply carries the pinhole.

Every refusal and a failed apply return an error behind `policy: pinhole: `:

| Cause | Error |
|---|---|
| Empty `Interface` | `policy: pinhole: interface name is empty` |
| Invalid `Local` address | `policy: pinhole: invalid local address` |
| Unspecified `Local` address | `policy: pinhole: unspecified local address <addr>` |
| `Local` port 0 | `policy: pinhole: local port 0 would open every port` |
| Invalid `Remote` | `policy: pinhole: invalid remote address` |
| Unspecified `Remote` | `policy: pinhole: unspecified remote address <addr>` |
| An allow `FirewallRule.Validate` refuses | `policy: pinhole: policy: firewall rule: ...` |
| Another interface than the installed ruleset's | `policy: pinhole: interface "<name>" is not the policy's interface "<name>"` |
| A failed apply | `policy: pinhole: policy: enforce: ...` |

The returned `close` is never nil, so a caller can defer it whatever the error, and a second call does nothing. It forgets the pinhole and applies the installed ruleset without its allows. It makes no backend call on a closed Enforcer, without an installed ruleset, or for a pinhole the installed ruleset left out. When that apply fails, `close` logs a Warn and forgets the pinhole all the same, and the backend may still hold its allows. The next apply that succeeds removes them: until then [`Sync`](#sync) applies even the block that is installed, on every pull. When that apply fails, `Sync` logs a Warn the first time and Debug for every repeat, and adopts the block all the same, because the backend holds the block's rules whatever the outcome. Such a failure rejects nothing and logs no Error.

The Enforcer holds a pinhole until its `close` runs, so every apply in between carries its allows: those of `Sync`, `ApplyFirewallRules`, `Withdraw` and `SetTransit`. `Teardown` forgets every pinhole, and a `close` after it does nothing.

An apply carries the allows of the pinholes on the interface it builds the rules for, and no others. Only a pinhole opened before the first apply can name another interface, since `OpenPinhole` has no installed ruleset to check it against then. Such a pinhole stays out of every apply for another interface, with one Warn, until its `close`, so a name no backend resolves never fails the applies of the policy.

An opening and a closing are one apply each. Each is an install, which restarts the [drop counts](#dropcounts), and each logs its `applied firewall rules` line at Debug, so a stream adds no Info line. Neither changes what `Status` reports or signals `Changed`.

A closed pinhole stops every new flow at once. On Linux the replies of a flow that ran while it was open still pass until connection tracking forgets the flow, as after the removal of any rule (see [Connection Tracking](./nftables-firewall.md#connection-tracking)). The desktop relay and the desktop attach therefore close their socket together with the pinhole.

The pinhole lines carry `component=policy`:

| Level | Message | Keys |
|---|---|---|
| `Debug` | `applied firewall rules` | `count`, `chain`; the apply of an opening, a closing, or the apply `Sync` repeats after a failed opening or close. Every other apply logs this line at Info |
| `Warn` | `policy pinhole close not applied, the next apply removes it` | `interface`, `local`, `remote`, `error` |
| `Warn`, `Debug` | `policy pinhole change still not applied, the next pull applies again` | `fingerprint`, `error`; at Warn for the first failure of the apply `Sync` repeats, at Debug for every repeat until an apply succeeds |
| `Warn` | `policy pinhole left out, its interface is not the policy's` | `interface`, `policy_interface`, `local`, `remote`; once per pinhole |

### Status and Changed

```go
type Status struct {
    Enforcement string              // api.PolicyEnforcementEnforcing, ...Disabled or ...Unavailable
    Synced      bool                // Sync ran at least once
    HasApplied  bool                // a pull's block is applied
    Applied     *api.PolicySnapshot // that block; nil when the applied pull carried policy: null
    Received    *api.PolicySnapshot // the block of the latest pull; nil for policy: null
    Rejected    *api.PolicySnapshot // the block the latest apply failed on; nil when it did not fail
    Reason      string              // why, as rejectionReason renders the error; "" without Rejected
    Attempts    int                 // applies of Rejected that failed in a row with the same reason; 0 without Rejected
}
```

`Status()` returns a copy whose blocks share no memory with the Enforcer's. Before the first `Sync`, and after a [`Withdraw`](#withdraw) until the next one, it is the zero `Status`. The startup baseline, `ApplyFirewallRules(nil, iface)`, records an installed default deny without setting `HasApplied`, because it is no ruleset of the control plane's. `Teardown` clears `HasApplied`, `Applied` and the rejection, so `Status` no longer claims a ruleset the backend dropped.

`Changed()` returns a channel of capacity 1. `Sync` signals it, without blocking, when it ran for the first time, or when the enforcement, `HasApplied`, the fingerprint or revisions of `Applied`, or the fingerprint, revisions or `Reason` of `Rejected` changed. `Attempts` and `Received` alone signal nothing. Several changes before the reader wakes collapse into one signal, and the reader then reads the latest `Status`.

### DropCounts

```go
func (e *Enforcer) DropCounts() (packets, bytes uint64, ok bool)
```

Returns what the installed ruleset's default deny dropped since it was installed. `ok` is false while enforcement is disabled, while nothing is installed, and for a backend that does not implement [`DropCounter`](#dropcounter), a `nil` backend and the Windows one included. Otherwise it reads the counts of `cfg.ChainName` from the backend and remembers them with the install they belong to. An install is an apply the backend accepted: a failed apply leaves the chain and its counters as they were, so the counts it remembered stay those of the install still in place.

A failed read returns the counts remembered for the same install, or `ok == false` when there are none, and logs `policy drop counters unavailable` at Warn with `chain` and `error`, once per run of failures. Returning the remembered counts keeps `drops` in every report of one install: the control plane counts the whole value of a report that follows one without counters, so a gap would count the same drops twice. A new install starts without remembered counts.

The read holds the Enforcer's lock, so the counts always belong to the install it remembers them for. It costs one dump of three chains on Linux and one `pfctl` run on macOS.

### Behavior by State

| `IsEnabled()` | `firewall` | `Preflight`                  | `ApplyFirewallRules`          | `Sync`                                         | `OpenPinhole`       | `Teardown`          |
|---------------|------------|------------------------------|-------------------------------|------------------------------------------------|---------------------|---------------------|
| `true`        | non-nil    | Backend probed               | Rules applied, `(true, nil)`  | Records `enforcing`; applies the block when it is not the installed one | Applies the installed ruleset with the pinhole's allows | Chain removed       |
| `true`        | `nil`      | No-op, `nil`                 | No-op, `(false, nil)`         | Records `unavailable`; no backend call         | No-op, a `close` that does nothing, `nil` | No-op               |
| `false`       | any        | No-op, `nil`                 | No-op, `(false, nil)`         | Records `disabled`; no backend call            | No-op, a `close` that does nothing, `nil` | No-op/chain removed |

### Error Prefixes

| Method              | Prefix               |
|---------------------|----------------------|
| `Preflight`         | `policy: preflight: `|
| `ApplyFirewallRules`| `policy: enforce: `  |
| `Withdraw`          | `policy: withdraw: ` |
| `SetTransit`        | `policy: transit: `  |
| `OpenPinhole`       | `policy: pinhole: `  |
| `Teardown`          | `policy: teardown: ` |

A ruleset the engine refuses to translate is additionally wrapped in the sentinel `ErrInvalidRuleset`, so callers can distinguish a permanently broken revision (`errors.Is(err, policy.ErrInvalidRuleset)`) from a transient netlink failure. The backend is never touched in that case — the previously installed chain stays in place. `Sync` records both kinds as a rejection and uses the sentinel only to choose its Error line.

## DeviceEnforcer

Holds the devices of a bridge's user access providers to the `rules` the control plane delivers with each provider. The [UserAccessManager](../bridge/user-access-integration.md#useraccessmanager) hands it a provider's rules with the devices it serves. The `DeviceEnforcer` translates them, tags the logged ones, and hands the result to a [`DeviceFirewall`](#devicefirewall). [Policy and Device Traffic](../bridge/user-access-integration.md#policy-and-device-traffic) says what that means for a device.

It works apart from the `Enforcer`. The policy block and the device rules are applied, refused and removed on their own. They share the `ConnLogger`, and on Linux and macOS the firewall controller. The [policy status report](#policy-status-report) covers the policy block alone. A provider whose device rules plexd cannot apply shows in the [user access status report](../bridge/user-access-integration.md#user-access-status-report) as `down` with `policy_not_applied`.

### Constructor

```go
func NewDeviceEnforcer(
    fw DeviceFirewall,
    connLog *ConnLogger,
    meshIface string,
    meshPrefix netip.Prefix,
    logger *slog.Logger,
) *DeviceEnforcer
```

- `connLog` is the `ConnLogger` of the `Enforcer`, so device and policy lines share one rate limit
- `meshIface` is the operating system's name of the WireGuard interface, and `meshPrefix` the prefix it was set up with, the zero prefix when WireGuard did not come up
- Logger is tagged with `component=policy`

`plexd up` creates one on a bridge that serves user access, unless `policy.enabled` is false or the platform has no backend. A node that has one declares the [`user_access_policy`](./wireguard.md#declaring-the-features) feature, and no other node does. With `policy.enabled: false` plexd applies no device rule and removes those an earlier run left.

### Apply

```go
type ProviderRules struct {
    ProviderID string
    Interface  string                // the operating system's name
    Pool       netip.Prefix          // the address pool; the zero prefix for a vendor provider
    Devices    map[string]netip.Addr // the served devices, by lower-case id
    Rules      []api.UserAccessRule
    Fresh      bool                  // the interface was created just now
}

func (e *DeviceEnforcer) Apply(p ProviderRules) error
```

`Apply` puts the rules of one provider into force on its interface, in place of the rule set that stands there:

1. It refuses every rule set while the mesh prefix is zero. WireGuard did not come up then, and there is no mesh to judge for.
2. It translates the rules and puts the logged ones ahead of the others; see [Translation](#translation).
3. It compares the result with what the backend holds for the interface, and returns when both are equal. An unlogged rule at another position is no change, as long as the unlogged rules keep their order. A logged rule counts as changed when its position or its device does, because a connection line names both. An equal set reaches the backend all the same while `Fresh` is set.
4. It tags the logged rules and hands the tags to the `ConnLogger`; see [Log tags and rule order](#log-tags-and-rule-order).
5. It calls `ApplyDeviceRules`, with `Fresh` set when the backend held no rule set for the interface or the interface was created just now, and logs `applied device rules` at Info with `provider_id`, `interface` and `count`, the number of rules the backend got.

After a failed call the `ConnLogger` gets back the tags of the rule set before, and the next `Apply` for that interface reaches the backend whatever its rules.

### Keep

```go
func (e *DeviceEnforcer) Keep(ifaces []string) error
```

`Keep` removes the rule set of every interface `ifaces` does not name. It calls the backend on the first call of a run, which removes what an earlier process left, and later only when an interface with a rule set is missing from `ifaces` or the last call failed. It returns the backend's error as it is, and the `ConnLogger` forgets the tags of the interfaces it removed. For the call at shutdown see [Graceful Shutdown](#graceful-shutdown).

Both methods are safe for concurrent use.

### Translation

A device rule is `{device_id?, protocol, destination_cidr, ports?, log?}`. Like a policy rule it is an allow, and the order of the rules carries no meaning. It becomes one `FirewallRule` with `Action: "allow"`, through the checks [`BuildFirewallRules`](#buildfirewallrules) makes, with these differences:

| Member | Translation |
|---|---|
| `device_id` | `SrcIP` is the address of that device. The ids are compared without regard to case. A rule for a device the provider does not serve is left out, because it matches no packet. Without `device_id` the rule holds for every device of the provider, and `SrcIP` stays empty |
| `destination_cidr` | `DstIP`, IPv4 or IPv6, with the bits behind the prefix length cleared. Behind an address pool, which is IPv4 only, a rule with an IPv6 destination is left out |
| `ports` | Required for `tcp` and `udp`. A policy rule without `ports` means every port instead |

No default deny is appended, because the backend drops what no rule allows. `Apply` reads a nil `Rules` like an empty list, which allows nothing. That a provider without `rules` is not judged at all is the manager's decision.

One rule plexd cannot translate refuses the whole rule set, and the backend is not called. That holds for a rule that would be left out too. The manager then takes the provider down with `policy_not_applied` (see [Reasons](../bridge/user-access-integration.md#reasons)). `Apply` leaves the rule set before it in force. Where a vendor's client or an interface plexd could not remove may go on sending, the manager puts an empty rule set in its place.

DECISION: a refused device rule set takes its provider down, rather than leaving the rule set before it in force as a refused policy revision does. The rule set before it may still allow a device what the control plane has revoked. The mesh nodes cannot stop that packet, because they see the bridge's address and accept it for the sake of the devices the bridge is to judge.

### Error texts

`Apply` puts `policy: device rules of provider "<id>": ` in front of every error:

| Cause | Text behind the prefix |
|---|---|
| WireGuard did not come up | `the mesh prefix is not known` |
| An unknown protocol | `rule <i>: unsupported protocol "<value>"` |
| `tcp` or `udp` without `ports` | `rule <i>: protocol "<value>" needs ports` |
| `ports` on `icmp` or `any` | `rule <i>: ports set on portless protocol "<value>"` |
| A range outside 1 to 65535, or with `to < from` | `rule <i>: port range <from>-<to> out of bounds` |
| A `destination_cidr` that is no prefix, or an IPv4-mapped IPv6 prefix | `rule <i>: destination_cidr: policy: firewall rule: <text>` |
| A failure of the backend | The backend's error |

`<i>` is the position in the provider's `rules`, counted from 0. The error of a rule plexd cannot translate matches `ErrInvalidRuleset`, and the backend's error stays reachable through `errors.Is`.

### DeviceMatcher

```go
func NewDeviceMatcher(rules []FirewallRule) (*DeviceMatcher, error)
func (m *DeviceMatcher) Match(src, dst netip.Addr, proto uint8, dstPort uint16) (tag string, ok bool)
```

`DeviceMatcher` finds the rule of a `DeviceRuleset` that allows a packet, for a backend that judges packets itself, which the [Windows rewriter](./wireguard.md#device-rules) does. `NewDeviceMatcher` parses the rules once. It refuses a rule `Validate` refuses, a deny, a rule with a source port, and an address that is no prefix. `Match` reports whether a rule allows the packet, and returns the tag of the first logged rule that does, `""` when only rules without a tag do. It takes port 0 for a packet without ports, which no rule with a port matches.

## DispatchHandler

Factory function returning a `reconcile.DispatchHandler` that hands the policy block of every successful pull to `Enforcer.Sync`.

```go
func DispatchHandler(enforcer *Enforcer, iface string) reconcile.DispatchHandler
```

The handler calls `enforcer.Sync(desired.Policy, iface)` and ignores a `nil` snapshot. [`Sync`](#sync) applies the block when it is not the installed ruleset and records the outcome for the [policy status report](#policy-status-report) and the node API. The handler does not touch WireGuard peers: `wireguard.ReconcileHandler` owns peer membership.

### Why the Dispatch Seam

DECISION: the apply runs on the dispatch seam, on every pull, rather than as a reconcile handler behind the differ's `PolicyChanged`. A reconcile handler could not retry a rejected revision: the reconciler stores the pulled block once the cycle completes, and the differ never offers its fingerprint again. Returning the error instead would hold back every other block of the snapshot. On the dispatch seam a failed apply holds nothing back, and `Sync` compares the pull with what is installed itself, so a rejected block is applied again on the next pull, and a pull with `policy: null` can be recorded as applied over the startup baseline.

The differ still compares the policy block and sets `StateDiff.PolicyChanged`, so a new fingerprint shows as `drift=policy` in the cycle log, but no reconcile handler acts on the flag. Dispatch handlers run before the reconcile handlers, so a new ruleset is installed before the WireGuard handler changes peers in the same cycle. The default deny stands throughout either way.

### Retry

`Sync` runs on every successful pull, every `reconcile.interval` (60 s by default) and on every trigger, such as a `policy_updated` event. A block that is not installed is applied again each time, without a backoff, until it succeeds or the control plane serves another block. While the retry fails, the node enforces the ruleset it applied before, and `Status` names the rejected block, its reason and the attempts in a row.

### Fingerprint Short-Circuit

`Sync` compares the pulled `fingerprint` with the installed ruleset's byte for byte and **never re-derives it from the rules**. A revision-only bump (same fingerprint) makes no kernel call and logs no `policy ruleset applied`. `Sync` records the block as applied all the same, so the policy status report and `GET /v1/policies` name its `revision_id` and `revisions`. A block without a fingerprint has no comparison key and is applied on every pull.

### Error Handling

No apply failure reaches the reconciler: a dispatch handler returns nothing, so the rest of the snapshot converges while the Enforcer retries on its own. The firewall keeps the last successfully applied ruleset, which is fail-closed.

`Sync` records a failed apply of a block with a fingerprint as `Rejected` and applies it again on every pull. The first failure of a fingerprint and reason logs at Error, with `revision_id`, `fingerprint` and `error`:

- `policy revision rejected, keeping previous ruleset` for a ruleset the engine refuses (`ErrInvalidRuleset`). Its rules are a permanent property of the revision, so the same block fails on every pull until the control plane serves another.
- `reconcile: apply firewall rules failed` for a failure of the backend, such as a netlink error.

Every repeat of the same fingerprint and reason logs `policy revision still rejected` at Debug with `revision_id`, `fingerprint` and `attempts`, so a revision stuck behind the retry does not repeat its Error every minute. A successful apply resets this, and the next failure logs at Error again. A failure with another reason logs at Error and restarts `attempts` at 1.

### Registration

```go
enforcer := policy.NewEnforcer(engine, fwCtrl, policy.Config{}, logger)

r := reconcile.NewReconciler(client, reconcile.Config{}, logger)
r.RegisterDispatchHandler(policy.DispatchHandler(enforcer, "plexd0"))
```

`plexd up` registers it on every node, after every other dispatch handler and so ahead of every reconcile handler.

## HandlePolicyUpdated

Factory function returning an `api.EventHandler` for real-time policy updates via SSE.

```go
func HandlePolicyUpdated(trigger ReconcileTrigger) api.EventHandler
```

When a `policy_updated` SSE event is received, the handler calls `trigger.TriggerReconcile()` to request an immediate reconciliation cycle. The event payload is not parsed — any policy update triggers a full reconcile.

### ReconcileTrigger

```go
type ReconcileTrigger interface {
    TriggerReconcile()
}
```

Satisfied by `*reconcile.Reconciler`. Extracted as an interface for testability.

### Registration

```go
dispatcher := api.NewEventDispatcher(logger)
dispatcher.Register(api.EventPolicyUpdated, policy.HandlePolicyUpdated(reconciler))
```

## Enforcement Behavior

> **Note:** The policy enforcement model is under active development. The behavior described here reflects the current design and may change in future versions.

- Policy changes are signalled by the control plane via the `policy_updated` SSE event, which triggers a reconcile; the merged policy itself is pulled in the `NodeStateSnapshot` envelope.
- The policy block filters at **L3/L4** (CIDR, port, protocol) on the mesh interface: an nftables input chain, forward chain and output chain on `plexd0` on Linux, pf rules on the kernel's `utunN` on macOS, WFP filters on the Wintun adapter on Windows.
- On all three platforms the rules govern mesh traffic addressed to the node itself, the mesh traffic it forwards, and what the node's own sockets send over the mesh. A node therefore rejects unsolicited mesh traffic to its own addresses until a rule allows it, and it drops what it sends to a mesh address until a rule allows that too; see [What the rules govern](./pf-wfp-firewall.md#what-the-rules-govern). On Linux the replies to a connection the node, or a host behind it, opened pass through connection tracking without a rule of their own, and so do the replies the node sends to a connection the policy let in; see [Connection Tracking](./nftables-firewall.md#connection-tracking). On macOS only TCP keeps state: the node's own TCP connections keep their replies, and the replies to what a rule lets in leave through stateless mirror lines. On Windows those replies leave through the ALE flow the inbound accept authorized.
- On Linux a border Node of an Area forwards a packet that arrives on the mesh interface from one peer and leaves through it to another ahead of its own ruleset, with the source unchanged: its [transit accept](./nftables-firewall.md#transit-rules) passes the packet before any policy rule or the default deny sees it. The sender's ruleset applies on the way out and the destination's on the way in, so the destination's ruleset judges the original sender, not the border Node. Every other Linux node that applies Areas drops such a packet ahead of its ruleset. The drop counts stay those of the default deny, because the transit drops are not counted. macOS and Windows render no transit rule (see [Forwarding on a border Node](./wireguard.md#forwarding-on-a-border-node)).
- What the node forwards into the mesh passes no rule of the policy block on its way out: traffic from a site-to-site peer or a host behind a bridge, and on Linux a container or Pod masqueraded onto the node's mesh address. On Linux the output chain also lets out unfiltered what leaves the mesh interface from a source that is not one of its addresses, such as a Pod's packet IPVS sends to a Service endpoint behind the mesh; see [Connection Tracking](./nftables-firewall.md#connection-tracking).
- What a device of a user access provider sends into the mesh, or to the bridge's mesh address, is held to the `rules` of that provider where it arrives on the bridge; see [DeviceEnforcer](#deviceenforcer). This covers a `wireguard` provider on Linux, macOS and Windows, and a `tailscale` or `netbird` provider on Linux. On Windows the default deny of the policy block also drops what a device sends to the bridge's mesh address, whatever the device rules say; see [The mesh address on a Windows bridge](./wireguard.md#the-mesh-address-on-a-windows-bridge). With `policy.enabled: false`, and for such a provider without `rules`, which a control plane that predates device rules delivers, no device rule applies, and the bridge forwards what the devices send into the mesh unfiltered.
- On macOS and Windows a `tailscale` or `netbird` client opens connections of its own into the mesh, so no device rule can judge what its users send. While enforcement is on, a provider of these kinds is down when it carries `rules`, and without them the policy block judges its client's connections like every other one the bridge opens; see [Device rules on macOS and Windows](../bridge/vpn-providers.md#device-rules-on-macos-and-windows).
- plexd's relay liveness probe, UDP to port 9 (`RelayProbePort`), leaves the mesh interface without a rule on every platform; see [Relay liveness probe](./wireguard.md#relay-liveness-probe). Its round-trip probe, UDP to port 7911 (`RTTProbePort`), passes the mesh interface without a rule in both directions on every platform, what the node sends and what arrives for it, but never what it forwards; see [Round-trip probe](./wireguard.md#round-trip-probe).
- The relayed path of a desktop stream passes through a [pinhole](#openpinhole) at each end: UDP between one socket of plexd's and one peer, opened for one allocation on the bridge and for one stream on the Node, and closed with it. No policy rule names that leg. On macOS the answers of an NTP server on the mesh pass through a pinhole as well, while a rule admits the queries.
- A rule with `log: true` makes plexd log each connection it allows, at a bounded rate, on Linux, macOS and Windows; see [Connection logging](#connection-logging). Windows does not log what it forwards under a policy rule. A device rule with `log: true` is logged on every platform.
- Every rule is an allow and rule order carries no meaning. The default stance is **deny-all**: the ruleset always ends with a default-deny rule that covers IPv4 and IPv6, and a `null` policy applies the default-deny-only ruleset.
- Rules may name IPv4 or IPv6 prefixes on Linux, macOS and Windows. A peer's allowed IPs are its IPv4 mesh address and the IPv4 [routed subnets](./wireguard.md#routed-subnets) the node accepted today, so an IPv6 rule governs IPv6 traffic only once the mesh carries it.
- A rule whose `destination_cidr` lies behind a bridge, inside a network a site-to-site tunnel reaches, governs what the node sends there: the node routes the bridge's routed subnets through the mesh interface, and the rules govern that traffic like any other the node sends over the mesh. A route admits nothing by itself. See [Site-to-Site VPN](../bridge/site-to-site-vpn.md) for where the bridge applies its own rules to a tunnel's traffic.
- Peer membership is **not** governed by policy — it comes from the snapshot `peers` block via `wireguard.ReconcileHandler`. Policy rules are CIDR-scoped, not node-ID references.
- On every successful pull plexd compares the block's fingerprint with the installed ruleset's and rebuilds the ruleset only when they differ. Revision-only bumps short-circuit and leave the ruleset untouched. A block plexd could not apply is applied again on every pull, and the node keeps the ruleset it applied before in the meantime.
- plexd reports what it enforces, the ruleset it applied, the one its latest apply failed on and the drop counters of its default deny to the control plane; see [Policy status report](#policy-status-report).

## Connection logging

A rule with `log: true` makes plexd write one line to its own log for each connection the rule allows, on Linux, macOS and Windows:

```text
time=2026-11-12T10:00:00.000Z level=INFO msg="policy rule allowed connection" component=policy revision_id=0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c4 rule=0 direction=in protocol=tcp src=10.99.0.3 dst=10.99.0.1 dst_port=7001
```

The keys come in this order:

| Key | Value |
|---|---|
| `revision_id` | The `revision_id` of the policy block the rule came from |
| `rule` | The rule's index in that block's `rules` array, counted from 0. The format carries no rule id, and plexsphere/plexsphere#1060 shows the ruleset of a revision |
| `direction` | `in` for traffic addressed to the node, `out` for what the node's own sockets send, `forward` for traffic routed through the node |
| `protocol` | `tcp`, `udp`, `icmp` (IP protocol 1), `icmpv6` (58), or the protocol number in decimal |
| `src`, `dst` | The source and the destination address |
| `dst_port` | The destination port, for `tcp` and `udp` only |

The line carries no source port. A connection that several logged rules allow is named after the first of them in the block's order.

A connection a logged [device rule](#deviceenforcer) allows gets a line of its own kind:

```text
time=2026-11-12T10:00:00.000Z level=INFO msg="device rule allowed connection" component=policy provider_id=0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1 device_id=0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1 rule=0 direction=forward protocol=tcp src=10.99.0.2 dst=10.42.0.7 dst_port=443
```

Three keys differ from the policy line, and the others mean the same:

| Key | Value |
|---|---|
| `provider_id` | The id of the provider the rule came with, in place of `revision_id` |
| `device_id` | The device the rule names. Left out for a rule that names none |
| `rule` | The rule's index in the provider's `rules`, counted from 0 |

`direction` is `forward` for a connection into the mesh and `in` for one to the bridge's mesh address. `src` is the address the device sends from, although the mesh node sees the bridge's mesh address. A connection that several logged device rules allow is named after the first of them.

### Log tags and rule order

After `BuildFirewallRules` succeeds, `Enforcer.ApplyFirewallRules`:

1. increments a generation counter, which counts the applies that got past the engine since plexd started;
2. gives every rule with `log: true` the `LogTag` `"<generation>/<index>"`, the index being the rule's position in the policy's `rules`;
3. moves the tagged rules ahead of the untagged ones and keeps the order within each group, so the default deny stays last;
4. inserts the untagged allows of the open [pinholes](#openpinhole) ahead of the default deny;
5. hands the rules and the policy's `revision_id` to `ConnLogger.SetRuleset` before the backend gets them, so an event the kernel produces right after the apply finds its rule;
6. calls `EnsureChain` and `ApplyRules`. When either fails, it calls `ConnLogger.Revert`, so repeated failures never push the tags of the installed ruleset out of the logger.

With enforcement disabled or no backend it returns before step 1. The generation changes with every apply, so a tag from one ruleset never names a rule of another. The backend hands the tag back with each event, and the `ConnLogger` turns it into the line's `revision_id` and `rule`, so the line never shows it.

DECISION: the logged rules go ahead of the unlogged ones. Every rule is an allow and rule order carries no verdict, so the move changes nothing that passes or drops. It makes every backend's first match a logged rule whenever one allows the connection, so a narrow logged rule still logs behind a Project's allow-all policy. A connection that several logged rules allow is named after the first of them in the policy's order. The backends get the reordered list, so a pf line's position follows it, while a connection line's `rule` stays the index in the policy. On Linux plexd writes the unlogged rules behind the logged ones as [nftables sets](./nftables-firewall.md#rule-sets) when they name an address, and each logged rule stays a rule of its own.

The `DeviceEnforcer` orders and tags a device rule set the same way. Its tags read `d<generation>/<index>`, the index being the position in the provider's `rules`, and one generation counter covers the rule sets of every interface, so a tag names one rule of one provider. A policy tag starts with a digit, so the first byte tells the two kinds apart. The `ConnLogger` keeps the device tags per interface, those of the rule set applied last and those of the one before, and an apply of the policy forgets none of them.

### Per platform

Each backend reads its kernel's own report and hands one `ConnEvent` per match to the `ConnLogger`:

| | Linux | macOS | Windows |
|---|---|---|---|
| Kernel source | nftables `log group 28772` in front of each logged rule, read over NFLOG | `log` on pf lines, read from `pflog0` through `/dev/bpf` | WFP classify-allow net events, delivered by `FwpmNetEventSubscribe4` |
| First packet only | `ct state new`; an unanswered flow's later packets are still new | TCP: a `flags S/SA` line in, `keep state` out; UDP, ICMP and other protocols: every packet | One event per ALE authorization: one per TCP connection and one per UDP or other flow. A connection open before its rule was logged is not reported |
| Directions | `in`, `forward`, `out` from the NFLOG hook | `out` from pf's direction; `in`, or `forward` when the destination is no address of the Mac | `in` from the filter at `ALE_AUTH_RECV_ACCEPT`, `out` from the filter at `ALE_AUTH_CONNECT` |

On macOS a UDP, ICMP or other non-TCP flow a policy rule allows yields one line per packet, and on Linux a flow yields one line per packet until its first reply, both within the rate limit below. The backend pages describe each reader: [nftables Firewall Controller](./nftables-firewall.md#connection-logging) and [pflog](./pf-wfp-firewall.md#pflog).

The logged device rules come through the same sources on Linux and macOS. On macOS every device rule keeps state, so pf reports one connection per flow for UDP and ICMP as well. On Windows the [rewriter](./wireguard.md#device-rules) judges the packets in plexd's own process and reports each flow a logged rule admits once, without an event of the filter engine.

On Windows plexd attributes each event of a policy rule to that rule by the filter that permitted it, never by its addresses. It logs no connection the node forwards under a policy rule: the forward layers are not ALE layers, so a forwarded flow has no authorization to report. The filter engine records permitted connections only while a host-wide engine option is on. plexd sets `collect_net_events` and the keyword `FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW` in `match_any_keywords` only while the applied ruleset holds a logged rule. It writes the host's previous values to `wfp-allow-events.json` under `data_dir` first, and restores them when no logged rule is left, at shutdown, and at the next start after a crash. While the option is on, Windows records every connection it permits on the host, not only those on the mesh adapter; see [Logged rules on Windows](./pf-wfp-firewall.md#logged-rules-on-windows).

### Rate limit

plexd writes at most 5 connection lines a second, with a burst of 50, the lines of policy and device rules taken together. At the default `log_fwd.report_interval` of 30 s that is at most 200 lines a batch, half of the forwarder's buffer of twice `batch_size`. A line beyond the limit is dropped and counted as rate limited. A record a reader knows it missed, through a full NFLOG socket on Linux or a BPF drop on macOS, is counted as lost. Windows reports no lost records: the `FwpmNetEventSubscribe4` subscription has no loss indicator. On the `windows-latest` runner it delivered all 50,000 events of a burst of 50,000 UDP flows sent in 3.7 s. Once a minute, when either count is above 0, plexd logs at Warn

```text
level=WARN msg="policy connection lines dropped" component=policy rate_limited=10 lost=3
```

and resets both counts to 0. No setting changes the rate: the control plane's `log` property decides what is logged, and `policy.enabled: false` stays the node's way out.

### When logging is unavailable

Logging never blocks enforcement. A backend whose reader cannot start installs the ruleset without its log tags and logs, once per apply that holds a logged rule:

```text
level=WARN msg="policy connection logging unavailable, logged rules are enforced without it" component=policy error="..."
```

The rules still pass and drop the same traffic, and no line names them. The same holds for a device rule set on Linux and macOS, whose logged rules then write no line until the rule set changes, because plexd does not apply an unchanged one again. The Windows rewriter reads no kernel source for the device rules, so nothing there can fail to start. The `error` names the cause, such as another process bound to NFLOG group 28772 on Linux or no free BPF device on macOS. On Windows the line also carries `chain`, and the causes include no state directory (`policy: wfp: allow events: no state directory`), an engine option plexd could not read or set (an `error` that starts `policy: wfp: allow events: read` or `policy: wfp: allow events: set`), a `fwpuclnt.dll` without `FwpmNetEventSubscribe4`, which the `error` names, or filter ids plexd could not read (`policy: wfp: list filters`). When turning the option on fails, plexd restores the host's previous values at once. On Linux and macOS a reader that started and then fails logs `policy connection log reader stopped` at Warn with `error`, and the next apply with a logged rule opens a new one.

The `ConnLogger` drops an event it cannot attribute and logs it at Debug with `tag`: `policy connection event names no logged rule` when the tag belongs to neither the ruleset applied last nor the one before, for a device tag those of its interface, and `policy connection event does not match its rule` when the rule's addresses, protocol and port do not match the event. For a device rule without `device_id` the source also has to lie in the provider's address pool, if the provider has one.

### Where the lines go

A connection line is a record of plexd's own log, so it lands where plexd's other lines do: the journal on Linux, `/Library/Logs/plexd/plexd.log` on macOS and the Application Event Log, provider `plexd`, on Windows. Log forwarding carries it to the control plane from there, as it carries every other plexd line.

On Linux without `journalctl`, as in the Docker image, the Kubernetes DaemonSet and OpenWRT, plexd has no source for its own output. There, with `log_fwd.enabled`, `plexd up` creates a [`QueueSource`](../observability/log-forwarding.md#queuesource) and passes its `Add` to `ConnLogger.ForwardTo`, so the connection lines of policy and device rules and the minute summary reach the control plane. plexd's other lines stay on stderr there, as before. On every platform `plexd up` runs `ConnLogger.Run` beside the log forwarder.

### ConnLogger

```go
func NewConnLogger(logger *slog.Logger) *ConnLogger
```

`ConnLogger` implements `ConnSink`. Its logger is tagged with `component=policy`, and all its methods are safe for concurrent use.

| Method | Description |
|---|---|
| `SetRuleset(revisionID string, rules []FirewallRule)` | Records the revision and index of every tagged rule of a ruleset about to be applied, by tag. The ruleset it held becomes the previous one, and the one before that is forgotten |
| `Revert()` | Makes the previous ruleset current again after a failed apply. Does nothing without a previous ruleset |
| `Event(ev ConnEvent)` | Looks the tag up in the current, then the previous ruleset, or in those of the device rule sets for a device tag, checks that the rule admits the event, takes a token from the bucket and logs the line |
| `Lost(n int)` | Adds `n` to the lost count |
| `Run(ctx context.Context)` | Logs `policy connection lines dropped` once a minute when either count is above 0, and resets both. Returns when `ctx` ends |
| `ForwardTo(fn func(ts time.Time, severity, message string))` | Also hands every line and summary to `fn`, with severity `info` or `warning` and the record as `slog.TextHandler` renders it, without the trailing newline. A nil `fn` stops forwarding |

## Policy status report

`StatusReporter` sends the Enforcer's record to the control plane as [`PUT /v1/nodes/{node_id}/policy-status`](../core/api-endpoints.md#policy-status): what the node enforces, the ruleset it applied, the ruleset its latest apply failed on and why, and how many packets and bytes its default deny dropped. Without the report the control plane cannot tell a ruleset the node applied from one it refused. The control plane derives the node's policy status from it, `applied`, `pending`, `rejected` or `not_enforced`, and logs every change of what the node enforces.

```go
type StatusClient interface {
    ReportPolicyStatus(ctx context.Context, nodeID string, req api.PolicyStatusRequest) (*api.PolicyStatusResponse, error)
}

func NewStatusReporter(interval time.Duration, nodeID string, client StatusClient, enforcer *Enforcer, logger *slog.Logger) *StatusReporter
func (r *StatusReporter) Run(ctx context.Context) error
func (r *StatusReporter) SetInterval(d time.Duration)
```

`*api.ControlPlane` satisfies `StatusClient`. A non-positive interval becomes 30 s, the default heartbeat interval. `plexd up` starts the reporter on every node, after the relay status reporter, at `heartbeat.interval`. `SetInterval` changes the interval while `Run` runs and ignores a value of 0 or less: `Run` takes it at its next select and restarts the interval, and a value set before `Run` applies from the first tick. `plexd up` re-paces the reporter that way with a delivered `heartbeat_interval` (see [Loops on the Heartbeat Interval](../core/heartbeat-service.md#loops-on-the-heartbeat-interval)). No configuration key turns it on or off: a node with `policy.enabled: false` reports `disabled`. Its log lines carry `component=policy`, and `Run` logs `policy status: reporter started` at Info with `interval` when it starts.

### What a report carries

`buildPolicyStatusRequest` builds every report from the Enforcer's [`Status`](#status-and-changed) and its [`DropCounts`](#dropcounts):

| Member | Content |
|---|---|
| `enforcement` | `Status.Enforcement`: `enforcing`, `disabled` or `unavailable` |
| `applied` | Set while `HasApplied` is: `{"revisions": []}`, without a fingerprint, for an applied pull with `policy: null`, and the block's `fingerprint` and `revisions` for a block with a fingerprint. Left out for an applied block without a fingerprint, which cannot be echoed, and while no pull's block is applied |
| `rejected` | Set while `Rejected` is: its `fingerprint` and `revisions`, and `Reason` as `reason` |
| `drops` | Set when `DropCounts` returns `ok`: `packets` and `bytes`, each capped at `math.MaxInt64` |

`revisions` go out as the pull listed them. A block from a control plane that sends none goes out with `[]`, because the contract refuses `null`. For a node that applied one block and rejected the next:

```json
{
  "enforcement": "enforcing",
  "applied": {
    "fingerprint": "j7Hn2mF0oQ9rXcV8yZ1aB4cD6eF8gH0iJ2kL4mN6oM0=",
    "revisions": [
      { "policy_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1", "revision_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1" }
    ]
  },
  "rejected": {
    "fingerprint": "q7vZ4Zx0d8nU1m3oW5bJk2pQ9rT6yH4sL0aE8cV1fG4=",
    "revisions": [
      { "policy_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1", "revision_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c2" }
    ],
    "reason": "policy: enforce: policy: invalid ruleset: policy: rule 0: unsupported action \"deny\""
  },
  "drops": { "packets": 5, "bytes": 500 }
}
```

### When a report is sent

- On every signal of `Enforcer.Changed()`: after the first `Sync`, and on every change of the enforcement, of the applied block, or of the rejected block or its reason. The interval restarts after such a send.
- On a tick of the interval, only when no report of the current state was accepted yet, which is the case after a failed send, or when the drop counters differ from the ones the control plane accepted last. A quiet node sends nothing, so the age of its last report is no liveness signal.
- Nothing before the Enforcer's first `Sync`: until then plexd could only report the startup baseline, which is no ruleset of the control plane's. A start that restores the [stored state](../core/reconciliation.md#stored-state) runs that first `Sync` with the stored block before its first pull, so a restarted node reports the restored ruleset.
- Nothing after a [`Withdraw`](#withdraw) until the next pull's `Sync`, which signals `Changed` and so sends a report at once.
- Nothing at shutdown: the contract defines no such report, and the control plane keeps the last one. `Run` returns `nil` when its context ends.

A change of `Attempts` alone sends nothing. Every send and every tick reads the drop counters once, so a quiet node costs one dump of three chains on Linux, or one `pfctl` run on macOS, per heartbeat interval.

DECISION: the reporter sends from a goroutine of its own, one report at a time, never from inside the dispatch handler, so a slow control plane never delays a reconcile cycle. This follows the [relay status reporter](../bridge/nat-relay.md#relay-status-report).

### Answers

| Answer | Log line | Level | Then |
|---|---|---|---|
| `200` | `policy status: reported`, with `enforcement`, `status` (the answer's), `applied_fingerprint` and `rejected_fingerprint` | Info for the first accepted report and when what the node applied, rejected or enforces changed since the last one; Debug when only the counters did | The report counts as accepted |
| `200` after a `501 policy_status_not_provisioned` | `policy status: control plane accepts policy status reports`, ahead of the line above | Info | As for any `200` |
| `404` with any code but `policy_status_node_gone`, which `api.IsPolicyStatusNotServed` classifies | `policy status: control plane does not accept policy status reports, not reporting until restart`, with `status` and `code` | Info, once | No further report until plexd restarts, as the contract asks |
| `501 policy_status_not_provisioned`, which `api.IsPolicyStatusNotProvisioned` classifies | `policy status: control plane has not provisioned policy status reports, retrying every interval`, with `status` and `code` | Info, once until a report is accepted | Every tick sends again |
| `api.ErrCredentialRefused` | `policy status: send failed`, with `error` | Debug, because the heartbeat names the cause when it parks the agent | The next tick sends again |
| `404 policy_status_node_gone` | `policy status: rejected, this node was removed`, with `code` | Warn, on every send | The next tick sends again |
| Any other failure: `400`, `401`, `403`, `413`, `500`, `503`, a `501` with another code, a transport error or a timeout | `policy status: send failed`, with `error` | Warn | The next tick sends again |

An error that arrives once the reporter's context is done is the shutdown itself and is not logged.

### Drop counters

Linux and macOS send `drops`. Windows never does: WFP keeps no per-filter counters and its drop events carry no byte count, so the contract's required `bytes` could not be filled. [DropCounter](#dropcounter) lists what each backend counts. `drops` is what the default deny dropped: the transit drops of a Linux node that applies Areas are left out, because neither belongs to the policy (see [Transit Rules](./nftables-firewall.md#transit-rules)), and so is what the [device rules](#deviceenforcer) of a bridge drop. On every platform `drops` is left out while enforcement is disabled or unavailable and while nothing is installed.

The counters start from 0 at every install, and the control plane reads a value below the previous one as a restart of the count. Opening and closing a [pinhole](#openpinhole) are installs too. The count therefore restarts with every allocation on a bridge that relays desktop streams. On a Linux Node it restarts with every desktop attach that offers the relayed path toward a bridge whose mesh address the Node knows, whatever path the stream then takes. On macOS it also restarts when plexd loads its pf anchor for another reason, such as a changed device rule set, because a load replaces the anchor whole. Within one install a failed read sends the counts read last; see [DropCounts](#dropcounts).

## Integration Points

### Reconciliation Loop

The policy dispatch handler plugs into `internal/reconcile` on the dispatch seam, so it runs on every successful pull, ahead of the WireGuard reconcile handler and every other reconcile handler:

```go
r := reconcile.NewReconciler(client, reconcile.Config{}, logger)
r.RegisterDispatchHandler(policy.DispatchHandler(enforcer, "plexd0"))
r.RegisterHandler(wireguard.ReconcileHandler(mgr))
```

### SSE Real-Time Updates

`HandlePolicyUpdated` triggers reconciliation when the control plane pushes a `policy_updated` event. The reconciliation cycle then pulls a fresh snapshot, and the dispatch handler hands its policy block to `Sync`, which applies it when it is not the installed ruleset.

### Status Reporter

`plexd up` runs the [`StatusReporter`](#policy-status-report) on its own goroutine beside the reconciler. It reads the Enforcer's `Status` on every `Changed` signal and on every tick, and sends through the shared control plane client.

### Node API

`GET /v1/policies` serves the same record as the report: the applied block, the enforcement, the latest pull's block, and whether the two are the same block (`in_sync`). `plexd policies` prints it; see [`GET /v1/policies`](../core/nodeapi.md#get-v1-policies) and [`plexd policies`](../core/cli.md#plexd-policies).

### Control Plane Types

| Type             | Package        | Usage                                                     |
|------------------|----------------|-----------------------------------------------------------|
| `api.PolicySnapshot` | `internal/api` | Merged policy block `{revision_id, fingerprint, rules[], revisions[]}`; `Clone` deep-copies it |
| `api.PolicyRevisionRef` | `internal/api` | One `{policy_id, revision_id}` pair of the block's `revisions`, echoed in the report |
| `api.PolicyRule` | `internal/api` | Allow rule: `protocol`, `source_cidr`, `destination_cidr`, `ports?`, `log?`; a legacy `action` key lands in `LegacyAction` |
| `api.UserAccessRule` | `internal/api` | Allow rule of a user access provider: `device_id?`, `protocol`, `destination_cidr`, `ports?`, `log?`; `UserAccessProvider.Rules` holds them: nil for an absent or `null` member, which leaves the devices unjudged, and empty for `[]`, which allows nothing |
| `api.PortRange`  | `internal/api` | Inclusive destination port range `{from, to}`             |
| `api.NodeStateSnapshot` | `internal/api` | Desired-state envelope from the control plane        |
| `api.PolicyStatusRequest` | `internal/api` | The policy status report: `enforcement`, `applied?`, `rejected?`, `drops?` |
| `api.PolicyStatusResponse` | `internal/api` | The report's `200` body: `accepted_at`, `status` |
| `api.Envelope` | `internal/api` | SSE event wrapper                                     |
| `api.EventPolicyUpdated` | `internal/api` | Event type constant `"policy_updated"`            |

### Graceful Shutdown

Call `Enforcer.Teardown()` to clean up firewall chains:

```go
<-ctx.Done()
if err := enforcer.Teardown(); err != nil {
    logger.Warn("policy teardown failed", "error", err)
}
```

`Teardown` also clears the Enforcer's record of the installed and the applied ruleset, so `Status` no longer claims a ruleset the backend dropped, forgets every open pinhole, and closes the Enforcer. `plexd up` tears the chain down before it waits for the reconciler, which can still be inside a cycle whose pull it fetched before the shutdown; a closed Enforcer makes the `Sync` of that pull, and any `ApplyFirewallRules`, a no-op, so the chain is not installed again. The status reporter sends no report at shutdown: `Run` returns `nil` when its context ends, and the control plane keeps the last report.

The device rules stay longer than the chain. A vendor client, or an interface plexd could not remove, can still bring packets of devices, so `plexd up` calls `DeviceEnforcer.Keep(nil)` only once the mesh interface is gone. When the mesh interface could not be deleted, the device rules stay in force. A failed `Keep` logs `device rules teardown error` at Error.
