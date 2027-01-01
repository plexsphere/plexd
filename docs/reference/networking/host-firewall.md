---
title: Host Firewall Guard
package: internal/hostfw
---

# Host Firewall Guard

On Linux plexd forwards packets through the kernel's forward hook on four paths: a border Node's transit between the peers of its Area, bridge mode's access routes, user access and site-to-site tunnels. nftables passes a packet only when every base chain on a hook accepts it, so the accept in plexd's own forward chain, `inet plexd` (see [nftables Firewall](./nftables-firewall.md)), ends only that chain. A forward base chain of another table still drops the packet: Docker's `ip filter FORWARD` has policy drop, and ufw with a forward policy of drop and firewalld do the same. The node then forwards nothing, while `area forwarding enabled` and the bridge's status reports read healthy.

The host firewall guard, `hostfw.Guard` in `internal/hostfw`, finds those chains and opens each path with an accept where the host firewall takes its operator's rules. Where it may not or cannot open a path, it logs the blocking chain with the rule to add, and it reports the path to the control plane in the heartbeat member [`forwarding_blocked`](#the-heartbeat-report). `hostfw.go` and the evaluator `eval.go` build on every platform, so the bridge managers hand their paths to a `Paths` whatever the platform. Only Linux builds a guard: macOS and Windows build none, and their heartbeat never carries the member.

## Constructor

```go
type Config struct {
    PolicyEnabled bool
    Open          bool
    Interval      time.Duration
    InNetns       func(func() error) error
}

func New(cfg Config, logger *slog.Logger) *Guard
func (g *Guard) Add(paths ...Path)
func (g *Guard) Remove(paths ...Path)
func (g *Guard) Blocked() []api.ForwardingBlocked
func (g *Guard) SetInterval(d time.Duration)
func (g *Guard) Run(ctx context.Context) error
func (g *Guard) Close() error
```

| Field | Set by `plexd up` to | Meaning |
|---|---|---|
| `PolicyEnabled` | `policy.enabled` | With false the guard opens nothing and reports with reason `policy_disabled` |
| `Open` | `policy.open_host_firewall` | With false the guard opens nothing and reports with reason `opening_disabled` |
| `Interval` | `heartbeat.interval` | The time between two interval checks, until `SetInterval` changes it; 0 reads as `DefaultInterval`, 30 s |
| `InNetns` | nil | Runs every netlink and legacy call; nil calls them directly. The real-kernel tests point it at a network namespace, as `nettest.Netns.Do` does |

`New` returns a guard with an empty set. Its log lines carry `component=hostfw`. `Add`, `Remove`, `Blocked` and `SetInterval` are safe for concurrent use and never wait on the firewall: `Run` checks the firewall on its own goroutine.

`SetInterval(d)` sets the time between two interval checks and ignores a `d` of 0 or less. `Run` takes the value at its next select and runs the next interval check `d` after it; a value set before `Run` replaces `Config.Interval` from the start. `Run` keeps the interval in force in a variable of its own, so the guard's `Config` is never written once it is built. `plexd up` re-paces the guard that way with a delivered `heartbeat_interval` (see [Loops on the Heartbeat Interval](../core/heartbeat-service.md#loops-on-the-heartbeat-interval)).

## Paths

```go
type Path struct {
    Kind string
    ID   string
    In   string
    Out  string
}

type Paths interface {
    Add(paths ...Path)
    Remove(paths ...Path)
}
```

A `Path` is one direction: packets that arrive on `In` and leave through `Out`. `Kind` is one of the `api.ForwardingPath` constants, and `ID` the provider ID of a `user_access` path or the tunnel ID of a `site_to_site` path, empty otherwise. A path that goes both ways is two `Path` values.

| Path (`Kind`) | Directions | `ID` | Added | Removed |
|---|---|---|---|---|
| `area_transit` | The mesh interface to itself, `plexd0` to `plexd0` | Empty | By `plexd up`, with the first check that declares `area_forwarding`, at start or with a later heartbeat | At shutdown, by `Close` |
| `bridge_access` | The mesh interface to `bridge.access_interface`, and back | Empty | By `Manager.Setup`, once `EnableForwarding` succeeded | By `rollbackSetup` and `Teardown`, beside `DisableForwarding` |
| `user_access` | The mesh interface to the provider's interface (`wg-ua-*`, `tailscale0`, NetBird's), and back | The provider ID | By `forwardIntoMesh`, once both of its steps succeeded, for the WireGuard and the vendor providers | By `stopProvider`, before it clears the provider's interface |
| `site_to_site` | The mesh interface to the tunnel's link (`wg-s2s-*`, `xf-s2s-*`, `ov-s2s-*`), and back | The tunnel ID | By `bringUpLocked`, where it sets the tunnel's interface | By `stopTunnel`, beside `disableForwarding` |

The relay, the desktop relay, public ingress and shared subnets never meet the forward hook, so they get no path. The relay forwards through its socket or a tcx redirect (see [Kernel Forwarding](../bridge/nat-relay.md#kernel-forwarding)), the desktop relay copies datagrams in the plexd process between a viewer's TURN connection, over UDP or TLS, and the allocation's relayed socket on the bridge's mesh address (see [Desktop Relay](../bridge/desktop-relay.md#data-flow)), ingress is a proxy in the plexd process, and a shared subnet adds only routes.

`plexd up` adds the `area_transit` path on every Linux node once it declares `area_forwarding`, whatever the pull's `border` says, and keeps it until shutdown, also when a later heartbeat withdraws the feature. The pull's `border` is the active state, which the control plane derives from the mark and the declared feature, so a node that dropped its report whenever `border` turned false would flap in and out of the border order. The accept has no effect on a node that forwards nothing between peers: its transit drop and a lowered forwarding switch still stop transit (see [Forwarding on a border Node](./wireguard.md#forwarding-on-a-border-node)).

The set is keyed by all four fields, so two kinds that forward between the same interfaces are two members, and they share one accept rule. `Add` ignores a path with an empty `In` or `Out`, because its rule would match every interface. `Remove` of a path not in the set does nothing. A change of the set makes `Run` check with trigger `paths`. The bridge managers hold a `Paths` that may be nil, and a nil one does nothing.

## Foreign Chains

A check reads the chains of other tables, never plexd's own. A foreign chain is a base chain on the forward hook in a table of family `ip` or `inet` whose name is not `plexd` and does not start with `plexd-`. That rule, `ownTable`, covers every table plexd writes: `inet plexd`, `inet plexd-devices`, `ip plexd-nat`, `ip plexd-mesh-nat` and `ip plexd-mss`. ip6 and the other families never see the IPv4 the paths carry, and base chains on other hooks are left out of the paths' walk, because no walk from the forward hook reaches them. For the [input port](#the-input-port) a check also reads the filter base chains on the input hook of foreign tables of family `ip`, `ip6` and `inet`.

`listForeign` lists them with one `ListChains` and one `GetRules` for each forward base chain and each regular chain of a foreign table. It skips a table without a forward base chain, and orders the tables by family and name and the base chains by name. Each rule carrying a comment that starts with `plexd forward `, or `plexd uplink ` for the input port, is one of plexd's own accepts, and the check keeps it for the [write pass](#where-the-accept-goes).

The legacy iptables `filter` table is read beside them, through the kernel, and its `FORWARD` chain evaluated last (see [Legacy iptables](#legacy-iptables)).

## Evaluation

Both readers fill one rule model: `fwChain{Name, Base, Policy, Rules}`, with each rule a list of `fwExpr` and its comment. `evaluate` walks a base chain for one direction and returns `drop`, `accept` or `unknown`, and for a drop the chain an accept goes to. It is pure and has no build tag.

### What a Rule May Hold

A rule matches only when every one of its expressions before its verdict is a condition the evaluator understands, and every condition holds for the direction:

| Expression | Reads as |
|---|---|
| `meta iifname` or `meta oifname`, then `cmp eq` or `cmp neq` | The interface name. Data that holds a NUL compares exactly: the bytes before the first NUL equal the name, and every byte after it is NUL. iptables-nft sends the name and one NUL, and nft pads it to 16 bytes. Data without a NUL is a prefix, as `eth+` and `eth*` are |
| `meta iif` or `meta oif`, then a `cmp` with 4 bytes | The interface index in native byte order, compared with `net.InterfaceByName(name).Index` at check time. An interface that does not exist makes the condition false, with `neq` too |
| `meta nfproto`, then a `cmp` with 1 byte | Holds for `NFPROTO_IPV4`: every path is IPv4 |
| `counter`, `log` and the xt match `comment` | No condition |
| `accept`, `drop`, `jump`, `goto`, `return`, `continue` | The verdict |
| `reject` and the xt target `REJECT` | Drop |
| The xt targets `LOG` and `NFLOG` | No verdict: the walk goes on |

Anything else makes the rule never match: payload, `ct`, `lookup`, `bitwise`, `range`, `limit`, any other meta key, a meta set, an immediate into a data register, a `cmp` other than `eq` and `neq`, another xt match or target, and a verdict map. The [input port](#the-input-port)'s walk reads a few payload and `bitwise` forms besides, which never hold for a path. A rule whose comment starts with `plexd forward ` or `plexd uplink ` is skipped, so plexd's own accept never hides the block it opened.

The guard recognizes rules that match on interfaces alone. A rule with addresses, connection tracking, marks or sets never matches, so the walk only enters a chain, accepts or drops through a rule whose conditions certainly hold for the direction. Such a rule makes the guard add a redundant accept, or report a block the operator already handled with a rule the guard cannot read. A drop behind such a condition goes unseen: the guard neither opens nor reports the direction it drops. Operators write their accept with interfaces alone:

```bash
sudo nft insert rule ip filter DOCKER-USER iifname "plexd0" oifname "plexd0" accept
```

### The Walk

The walk follows the kernel's:

- The end of a regular chain returns to the rule after the jump into it. A `goto` replaces the frame it leaves, so the end of its chain returns to the frame below the one that jumped.
- The end of a base chain, and a `return` in it, apply its policy. A base chain without a policy accepts.
- A jump or a goto to a chain that does not exist never matches, and neither does one to a base chain, which the kernel refuses.
- Nesting deeper than 16, the kernel's jump stack (`NFT_JUMP_STACK_SIZE`), gives `unknown`, which counts as not blocked.

### The Target

For a drop, the target is the first chain named `DOCKER-USER` the walk entered before the dropping verdict, and otherwise the base chain. The walk only enters a chain through a rule whose conditions certainly hold, so an accept at the head of the target is reached. Docker leaves `DOCKER-USER` to its operator and jumps there first from `FORWARD`. For Docker's chain set, `FORWARD` with policy drop jumping to an empty `DOCKER-USER` and to `DOCKER-FORWARD`, whose rules match `docker0` and carry an xt conntrack match, `plexd0` to `plexd0` gives `drop` with target `DOCKER-USER`. An accept `iifname "plexd0" oifname "plexd0" accept` in `DOCKER-USER` makes it `accept`, in the name and NUL encoding of iptables-nft and in nft's 16-byte encoding alike.

## Where the Accept Goes

With both switches on, each direction gets an accept at the head of the target of every nftables chain that drops it. plexd's accept in an `ip` table is `meta iifname`, `cmp eq <in>` and a NUL, `meta oifname`, `cmp eq <out>` and a NUL, `counter`, `accept`: exactly what iptables-nft writes for `-i <in> -o <out> -j ACCEPT`, so the chain holds no expression iptables-nft does not write itself. In an `inet` table, which sees IPv6 too, `meta nfproto ipv4` comes first. The rule's user data is one comment TLV, `userdata.AppendString(nil, userdata.TypeComment, "plexd forward <in> <out>")`, the encoding `transitTag` uses for `plexd transit` (see [Transit Rules](./nftables-firewall.md#transit-rules)).

Take a node that is a border Node and a bridge whose access interface is `eth0`, on a host with Docker's `ip filter` table and an `inet fw` table whose forward chain has policy drop. One check inserts its six accepts in the order of table, chain and interfaces, each at the head of its chain, so a chain lists them in the reverse order. nftables 1.1.3 prints them so, with the counter values left out as on the [nftables page](./nftables-firewall.md#connection-tracking):

```
table ip filter {
    chain DOCKER-USER {
        iifname "plexd0" oifname "plexd0" counter accept comment "plexd forward plexd0 plexd0"
        iifname "plexd0" oifname "eth0" counter accept comment "plexd forward plexd0 eth0"
        iifname "eth0" oifname "plexd0" counter accept comment "plexd forward eth0 plexd0"
    }

    chain FORWARD {
        type filter hook forward priority filter; policy drop;
        jump DOCKER-USER
    }
}
table inet fw {
    chain forward {
        type filter hook forward priority filter; policy drop;
        meta nfproto ipv4 iifname "plexd0" oifname "plexd0" counter accept comment "plexd forward plexd0 plexd0"
        meta nfproto ipv4 iifname "plexd0" oifname "eth0" counter accept comment "plexd forward plexd0 eth0"
        meta nfproto ipv4 iifname "eth0" oifname "plexd0" counter accept comment "plexd forward eth0 plexd0"
    }
}
```

iptables-nft reads the same rule back as `-A DOCKER-USER -i plexd0 -o plexd0 -m comment --comment "plexd forward plexd0 plexd0" -j ACCEPT`.

Each insert goes to the head of its chain, without a position, in a batch of its own, so a chain that refuses it fails only its own path. A check writes in one pass after it evaluated every path:

1. It deletes every plexd accept that no path wants, and every duplicate of a wanted one, by its handle, each in a batch of its own. Each delete logs `host firewall accept removed`, and a failed one `host firewall accept removal failed`.
2. It inserts every wanted accept that is missing, in the order of table, chain and interfaces, and logs `host firewall opened for forwarding` for each path the insert opens.

A wanted accept that exists is left alone, so a plexd that was killed and starts again leaves no gap. When a rule above it drops its direction, as an operator's `nft insert rule ... drop` does, the accept is no longer reached: the guard deletes it and inserts it at the head again, as a restart over the same ruleset would. An accept already at the head never moves, so a ruleset the walk misreads cannot make the guard move the same accept on every check. The start check also deletes the accepts of a killed run that no path wants. The pass runs while policy or opening is off too, so a plexd that starts with `policy.open_host_firewall: false` after a kill deletes the accepts the killed run left.

The accept matches the interfaces of one direction and nothing else. The chain it sits in lets every packet of that direction pass, and plexd's own forward chain decides what the node forwards, which is why the guard writes only with `policy.enabled` on. What a `user_access` path carries into the mesh is decided by the [device rules](./nftables-firewall.md#device-rules) of the provider instead, and plexd forwards it unfiltered when the provider has no `rules`.

## Reasons

For each blocked direction the guard decides in this order:

| Order | Condition | The guard | Reported with `reason` |
|---|---|---|---|
| 1 | `policy.enabled` is false | Opens nothing: without plexd's chain behind the accept, nothing of plexd's filters what passes | `policy_disabled`, with the first blocker |
| 2 | `policy.open_host_firewall` is false | Opens nothing | `opening_disabled`, with the first blocker |
| 3 | Both are on | Wants an accept in every nftables blocker's target | The first blocker that remains: a legacy one as `legacy_backend`, an nftables one whose insert failed as `open_failed`. A direction whose every blocker was opened is not reported |

The blockers of a direction are ordered nftables chains first, by family, table and chain name, and then the legacy `filter` table. An `open_failed` entry carries the insert's error in its Warn line, such as `hostfw: insert into ip filter DOCKER-USER: no such file or directory`, and the next check tries the insert again.

### The Switch

`policy.open_host_firewall` is a `*bool` read through `OpenHostFirewallEnabled()`: an omitted key means on, and an explicit `false` survives `ApplyDefaults` as written (see [Config](./network-policy.md#config)). It sits under `policy` because opening needs enforcement on. With `false`, `plexd up` logs `host firewall opening disabled by policy.open_host_firewall` at Info once at start, and the guard logs and reports what it would open. An existing deployment sets nothing, so after an upgrade a Linux host whose firewall drops a path gets plexd's accept in that firewall without a configuration change (see [Configuration](../core/configuration.md#policy)).

With `policy.enabled: false` the host firewall decides what the node forwards, as before the guard: the guard only detects and reports, with reason `policy_disabled`.

## The Input Port

The [uplink listener](./uplink-node.md) is a listener plexd serves to hosts outside the mesh, and a host firewall's input chain can drop its connections as a forward chain drops a path. The guard holds one input port and opens it the way it opens a path. It opens nothing for the desktop relay: the relay's UDP port and TLS port are left to the host firewall's operator (see [Ports and the Host Firewall](../bridge/desktop-relay.md#ports-and-the-host-firewall)). It opens nothing for the [time server](./time-server.md#reaching-a-marked-node) either: on a Node marked as a time server, allow inbound UDP port 123 yourself. The input port is set through `InputPorts`:

```go
type InputPort struct {
    Port    uint16
    Sources []netip.Prefix
    In      []string
}

type InputPorts interface {
    SetInputPort(p *InputPort)
}
```

`Port` is the listener's TCP port, `Sources` the prefixes it admits, and `In` the interfaces that carry the addresses it reports. `SetInputPort` stores a copy, each source masked and duplicates dropped, and makes `Run` check with trigger `paths` when it changed. A nil port, or one without a source or an interface, opens nothing and logs nothing, and the next check deletes the accepts of the port it replaced. After `Close` it does nothing. Like `Add`, it never waits on the firewall. On Linux `plexd up` hands the guard to the uplink server as its `InputPorts`; nil stands in for it on macOS and Windows.

A check walks, for each filter base chain on the input hook of a foreign table, each source of the table's families (`ip` IPv4, `ip6` IPv6, `inet` both) and each interface of `In`, a TCP SYN from the source to the port. For that walk the evaluator also reads:

| Expression | Reads as |
|---|---|
| `meta l4proto`, then a `cmp` with 1 byte | Holds for TCP |
| `meta nfproto`, then a `cmp` with 1 byte | Holds for the source's family |
| A payload load of the transport destination port, then a `cmp` with 2 bytes | The port, compared as a value |
| A payload load of the IPv4 or the IPv6 source address, a `bitwise` mask or none, then a `cmp` | A prefix: `eq` holds when the walked source lies inside it, `neq` when the two are disjoint. A partial overlap holds neither way, nor does a mask that is not a prefix or an address of the other family |

A path's direction carries no protocol, so these conditions never hold for it, and the paths' results stay as they were. Sets, ranges and `ct` still never match, so `ct state established,related accept` does not pass the SYN.

With both switches on, a source that a chain drops gets one accept at the head of the walk's target, whatever interface the walk took: in an `inet` table `meta nfproto` of the prefix's family first, then `meta l4proto tcp`, the source address under the prefix's mask (no mask for a single address), the transport destination port, `counter` and `accept`, the rule nft writes for `ip saddr <prefix> tcp dport <port> accept`. Its comment is `plexd uplink <port> <prefix>`. The write pass deletes every `plexd uplink ` rule the input port no longer wants, so a changed port or prefix leaves no stale accept. Otherwise the [reasons](#reasons) of a path apply: `policy_disabled`, `opening_disabled`, or `open_failed` for an insert that failed.

Input blocks never enter `Blocked()`, because the heartbeat's `forwarding_blocked` has no kind for them. They are logged:

| Level | Message | Keys | When |
|---|---|---|---|
| Info | `host firewall opened for uplink connections` | `port`, `source`, `table`, `chain`, `trigger` | For each inserted accept |
| Warn | `host firewall drops uplink connections` | `port`, `source`, `in` (the first interface the chain drops), `backend=nftables`, `table`, `chain`, `reason`, `rule`, and `error` for `open_failed` | A source enters the report or its entry changes |
| Info | `host firewall no longer drops uplink connections` | `port`, `source` | A source leaves the report while the input port still holds it |

`rule` is `nft insert rule <family> <table> <chain> ip saddr <prefix> tcp dport <port> accept`, with `ip6 saddr` for an IPv6 prefix. The legacy iptables `INPUT` chain is not read.

## Triggers

`Run` checks the firewall until its context ends or `Close` is called. Each check carries a trigger, which `host firewall opened for forwarding` logs:

| Trigger | When |
|---|---|
| `start` | Once when `Run` starts. It sweeps the accepts of a killed run that no path wants |
| `paths` | After every `Add` or `Remove` that changed the set |
| `nftables_change` | 1 s after the first relevant nftables change event of a burst; later events within that second fold into the same check. Also at once when the event channel closes |
| `interval` | Every `Config.Interval`, which `plexd up` sets to `heartbeat.interval`, 30 s by default, or the interval `SetInterval` set last. It also catches changes of the legacy table, which raise no nftables event |

While the set is empty and no input port is set, no check runs, except the start check and the one right after the set became empty, which deletes the accepts no path wants any more.

`Run` subscribes to nftables change events with `Conn.AddMonitor`, for all actions and objects, and keeps only table, chain and rule events of families `ip`, `ip6` and `inet` whose table is not plexd's own. An event whose object could not be decoded counts, since a check costs little. plexd's own policy applies rewrite `inet plexd` on every pull that changes it, its device rules rewrite `inet plexd-devices`, and neither ever triggers a check. The monitor asks for everything and `Run` filters by type, because github.com/google/nftables v0.3.0 tests a message against a narrower filter as `(monitorFlags&1)<<msgType`, so a filter without new tables delivers nothing.

A failed subscribe logs `host firewall change watch unavailable` at Warn with `error`, once per run of failures, and is tried again at each interval tick, so the guard then repairs at the interval alone. A closed event channel means the watch ended, after an overflow for instance, and changes may have been missed: it logs `host firewall change watch stopped` at Warn, checks at once with trigger `nftables_change`, and subscribes again at the next tick.

A check costs one `ListChains`, one `GetRules` for each forward base chain and regular chain of each foreign table, one legacy read and one interface lookup for each interface a path names. A check with an empty set lists the chains alone.

A listing that fails logs `host firewall check failed` at Warn with `error`, once per run of failures. The check writes nothing and keeps the last report.

## Legacy iptables

plexd reads the legacy iptables `filter` table through the kernel, never through the iptables binaries, and never writes to it. A legacy write replaces the whole table (`IPT_SO_SET_REPLACE`) and races its owner, so a path that table drops is only reported, with reason `legacy_backend` and the `iptables-legacy` command to run (`legacy_linux.go`).

- **Gate.** plexd reads `/proc/thread-self/net/ip_tables_names` and goes on only when a line reads `filter`. Otherwise a getsockopt for the table would make the kernel load `iptable_filter` and register the legacy hooks. A missing file means no legacy tables, with no error and no log.
- **Read.** plexd opens a raw IPv4 socket (`AF_INET`, `SOCK_RAW`, `IPPROTO_RAW`), which needs `CAP_NET_RAW`, and asks for `IPT_SO_GET_INFO` (64) at level `SOL_IP`, which returns the hook offsets and the table's size, and then for `IPT_SO_GET_ENTRIES` (65), which returns the entries. It decodes them with explicit offsets and `binary.NativeEndian`, never with Go struct mirrors, because Go aligns a `uint64` to 4 bytes on mipsle while the C ABIs of amd64, arm64 and mipsle align the entries' counters to 8. A table whose `FORWARD` hook is not valid gives no blocker.
- **FORWARD.** The chain runs from the hook's first entry to its underflow, and its policy is the verdict of the entry at the underflow. A user chain begins after an `ERROR` target that names it.
- **Verdicts.** The standard target carries -1 for `DROP`, -2 for `ACCEPT` and -5 for `RETURN`. A value of 0 or more is a jump to that offset, or a goto when the entry's flags carry `IPT_F_GOTO`; a jump to the next entry is a rule without `-j`. `REJECT` reads as drop, `LOG` and `NFLOG` go on, and any other target never matches.
- **Conditions.** The interface condition holds when, for every byte, `(name[i] ^ iface[i]) & mask[i] == 0`, with the name NUL-padded to 16 bytes; `IPT_INV_VIA_IN` and `IPT_INV_VIA_OUT` invert it. A rule never matches when its source or destination mask is set, its protocol is set, another inversion bit or a flag other than `IPT_F_GOTO` is set, or it carries a match.

A blocker in the legacy table is reported with backend `iptables_legacy`, table `filter` and chain `FORWARD`, and the Warn line's `rule` reads `iptables-legacy -I <target> -i <in> -o <out> -j ACCEPT`. `DOCKER-USER` is the target there too when the walk entered it. A failed read returns `hostfw: legacy: get info: <cause>` or `hostfw: legacy: get entries: <cause>`, and a table plexd cannot decode `hostfw: legacy: malformed table: <what>`, which wraps `ErrLegacyMalformed`: a blob that ends inside an entry, an offset that points outside it, or a size above 256 MiB. Any such error logs `host firewall legacy iptables unreadable` at Warn with `error`, once per run of failures, and the check goes on without legacy blockers.

Inspect the table with:

```bash
cat /proc/net/ip_tables_names                # filter is listed only while a legacy filter table exists
sudo iptables-legacy -S FORWARD
```

## Log Lines

The guard's lines carry `component=hostfw` and are logged on transitions only. `id` is logged only when the path has one.

| Level | Message | Keys | When |
|---|---|---|---|
| Info | `host firewall opened for forwarding` | `path`, `id`, `in`, `out`, `table`, `chain` (where the accept went), `trigger` | For each path an inserted accept opens |
| Info | `host firewall accept removed` | `in`, `out`, or `port` and `source` for an accept of the input port, then `table`, `chain` | For each plexd accept a check or `Close` deleted |
| Warn | `host firewall accept removal failed` | `in`, `out`, `table`, `chain`, `error` | A delete of a check failed; the next check tries again |
| Warn | `host firewall drops forwarded traffic` | `path`, `id`, `in`, `out`, `backend`, `table`, `chain`, `reason`, `rule`, and `error` for `open_failed` | A direction enters the report or its entry changes: its backend, table, chain or reason |
| Info | `host firewall no longer drops forwarded traffic` | `path`, `id`, `in`, `out` | A direction leaves the report while its path is still in the set |
| Warn | `host firewall check failed` | `error` | A listing failed; once per run of failures |
| Warn | `host firewall legacy iptables unreadable` | `error` | The legacy read failed; once per run of failures |
| Warn | `host firewall change watch unavailable` | `error` | The subscribe to nftables events failed; once per run of failures |
| Warn | `host firewall change watch stopped` | none | The event channel closed |
| Warn | `host firewall report truncated` | `entries`, `kept` | The report holds more than `MaxForwardingBlocked` entries; once per run of such checks |

`rule` is the command that opens the direction by hand at the head of the target: `nft insert rule <family> <table> <target> iifname "<in>" oifname "<out>" accept`, with `meta nfproto ipv4 ` in front of `iifname` for an `inet` table, or `iptables-legacy -I <target> -i <in> -o <out> -j ACCEPT`. With the text handler the line reads:

```
level=WARN msg="host firewall drops forwarded traffic" component=hostfw path=area_transit in=plexd0 out=plexd0 backend=nftables table="ip filter" chain=FORWARD reason=opening_disabled rule="nft insert rule ip filter DOCKER-USER iifname \"plexd0\" oifname \"plexd0\" accept"
```

The [input port](#the-input-port) has three lines of its own. `plexd up` logs two lines of its own: `host firewall opening disabled by policy.open_host_firewall` at Info once at start when the switch is off, and `host firewall teardown error` with `error` when `Close` fails at shutdown.

## The Heartbeat Report

`Blocked()` returns a copy of the last report: nil before the first check and while nothing is blocked. `buildHeartbeatRequest` puts it into `HeartbeatRequest.ForwardingBlocked` on every heartbeat, so the member shows the last check, and a check whose listing failed leaves the last report in place. With a nil guard, on macOS and Windows, the member stays empty. The member is `omitempty`, so it appears only while a direction is blocked:

```json
"forwarding_blocked": [
  {"path": "area_transit", "in": "plexd0", "out": "plexd0", "backend": "nftables", "table": "ip filter", "chain": "FORWARD", "reason": "opening_disabled"},
  {"path": "bridge_access", "in": "eth0", "out": "plexd0", "backend": "nftables", "table": "ip filter", "chain": "FORWARD", "reason": "opening_disabled"},
  {"path": "bridge_access", "in": "plexd0", "out": "eth0", "backend": "nftables", "table": "ip filter", "chain": "FORWARD", "reason": "opening_disabled"}
]
```

There is one entry per blocked direction, and it names the first blocker plexd did not open (see [Reasons](#reasons)). `table` is `"<family> <name>"` as nft prints it for `nftables`, and `filter` for `iptables_legacy`. `chain` is the base chain whose verdict drops the direction, not the target the rule goes to. `id` is absent for `area_transit` and `bridge_access`. The entries are sorted by `path`, `id`, `in` and `out`. A report holds at most `api.MaxForwardingBlocked` entries, `1 + 2 + 2*MaxUserAccessStatusProviders + 2*MaxSiteToSiteStatusTunnels`, which is 1,027: one `area_transit` direction, two `bridge_access` directions, and two per user access provider and per site-to-site tunnel a status report can hold. Beyond it the sorted report is cut, and `host firewall report truncated` is logged with `entries` and `kept`. See [ForwardingBlocked](../core/api-types.md#heartbeat) for the type and its constants.

A control plane that predates [plexsphere/plexsphere#1228](https://github.com/plexsphere/plexsphere/issues/1228) decodes the heartbeat strictly and refuses every heartbeat that carries the member with `400 malformed_heartbeat_request`. plexd has no fallback, so the control plane is upgraded first (see [Upgrade order](../core/heartbeat-service.md#upgrade-order)). A control plane that reads the member can stop counting the node as an active border Node and show the cause.

## Wiring in plexd up

`newHostFirewallGuard` builds the guard on Linux (`up_linux.go`) with `PolicyEnabled` from `policy.enabled`, `Open` from `policy.open_host_firewall` and `Interval` from `heartbeat.interval`, and returns nil on macOS and Windows. `plexd up` holds it as an interface, `hostfw.Paths` and `hostfw.InputPorts` with `Run`, `Blocked`, `SetInterval` and `Close`, behind an indirection variable the tests replace, and hands it to the [uplink server](./uplink-node.md#host-firewall) as its `InputPorts`. It builds the guard right before the bridge block, in every mode, and hands it to the bridge manager with `SetForwardPaths` before `Setup`, and to the user access and site-to-site managers as `ForwardPaths`. Every check that declares `area_forwarding`, at start and with each heartbeat, adds `{area_transit, "", <mesh interface>, <mesh interface>}`, the interface `wireguard.interface_name` names; the set ignores a path it holds already, and a withdrawal removes nothing. `Run` starts as a goroutine of its own beside the heartbeat (see [Startup Sequence](../../concepts.md#startup-sequence-plexd-up)).

## Shutdown

`Close` makes `Run` return, waits for it, then deletes every plexd accept in one final pass and logs `host firewall accept removed` for each. A failure there is returned as `hostfw: close: <cause>`. After `Close`, `Add` and `Remove` do nothing, and a second `Close` returns nil. `Run` returns the context's error when its context ends, and nil after `Close`. A second `Run`, and a `Run` after `Close`, return nil at once.

`plexd up` calls `Close` after `bridgeMgr.Teardown` and the uplink server's `Stop`, and before `enforcer.Teardown`, so the forwarding has stopped and plexd's own forward chain still stands behind each accept until the accept is gone (see [Shutdown Sequence](../../concepts.md#shutdown-sequence)).

## Error Prefixes

| Call | Error |
|---|---|
| `ListChains` | `hostfw: list chains: <cause>` |
| `GetRules` | `hostfw: list rules of <family> <table> <chain>: <cause>` |
| `InsertRule` and its `Flush` | `hostfw: insert into <family> <table> <chain>: <cause>` |
| `DelRule` and its `Flush` | `hostfw: delete from <family> <table> <chain>: <cause>` |
| The legacy read | `hostfw: legacy: get info: <cause>`, `hostfw: legacy: get entries: <cause>`, `hostfw: legacy: malformed table: <what>`, and `hostfw: legacy: <cause>` for an `ip_tables_names` that cannot be read |
| `Close` | `hostfw: close: <cause>`, the errors of the final pass joined |

## Limits

- The guard recognizes accepts that match on interfaces alone, and for the input port on protocol, source prefix and destination port too. A rule with addresses, connection tracking, marks or sets is treated as not matching, so the guard adds a redundant accept beside an operator's accept of that kind, or keeps reporting a direction such an accept already passes. A drop of that kind goes unseen: the guard neither opens nor reports the direction it drops.
- The guard reads only what github.com/google/nftables v0.3.0 lists. When it lists a rule, the library drops every expression its listing has no Go type for (`exprFromName` in `expr/expr.go`) and keeps the others. The listing maps no type to `rt`, `socket`, `tproxy`, `dup` and `byteorder`, which the library can write, and the library has no type at all for the kernel's `osf`, `xfrm` and `tunnel`. A condition on one of them loses the expression that loads its register and keeps its `cmp`, which then compares a register nothing in the rule loaded, so the rule never matches, as one with an address never does: a drop on such a condition goes unseen. Only when an earlier `meta` of the same rule loaded that register does the `cmp` compare that key instead.
- The paths are IPv4 only: they carry IPv4, plexd reads their chains in tables of family `ip` and `inet` alone, and its accept in an `inet` table matches `meta nfproto ipv4`. The input port is read for IPv4 and IPv6 sources, in `ip`, `ip6` and `inet` tables.
- Linux only. macOS and Windows build no guard.
- A reload of firewalld or ufw that rewrites the table removes plexd's accept. The change watch adds it back about 1 s after the change, or the next interval check when the watch is down, and the path drops in between.
- The legacy table is read and reported, never written, and its changes are seen at the interval alone.
- An `iif` or `oif` condition compares the index of the interface when the check runs, and a missing interface makes it false.
- The accept lets every packet of its direction pass the chain it sits in. What the node forwards is then filtered by plexd's policy, and what a user access device sends into the mesh by its provider's device rules, not by the host firewall's other rules for that direction. Set `policy.open_host_firewall: false` to keep the host firewall's rules in charge.

## Downgrade

A clean stop deletes every accept the guard wrote. A plexd that is killed, or that crashes, leaves its accepts in the host firewall, and the next start of a plexd with the guard keeps those a path wants and deletes the others. An older release does not know them, so after a kill followed by an older release the `plexd forward` and `plexd uplink` rules stay, and keep the host firewall open for their directions and the uplink port. Find them with their handles and delete each by handle:

```bash
sudo nft -a list ruleset | grep 'plexd forward\|plexd uplink'  # Each accept and its handle
sudo nft -a list chain ip filter DOCKER-USER              # The chain one of them sits in
sudo nft delete rule ip filter DOCKER-USER handle 4       # Delete it by the handle the listing shows
```

`nft -a` prints the handle after each rule, here with the counter values left out:

```
table ip filter {
    chain DOCKER-USER { # handle 1
        iifname "plexd0" oifname "plexd0" counter accept comment "plexd forward plexd0 plexd0" # handle 6
        iifname "plexd0" oifname "eth0" counter accept comment "plexd forward plexd0 eth0" # handle 5
        iifname "eth0" oifname "plexd0" counter accept comment "plexd forward eth0 plexd0" # handle 4
    }
}
```

Each rule is deleted on its own, in its own table and chain. An accept in an `inet` table is deleted the same way, such as `sudo nft delete rule inet fw forward handle 2`.

On a host without the `nft` command, `sudo iptables -S DOCKER-USER` lists the accept of an `ip` table as `-A DOCKER-USER -i plexd0 -o plexd0 -m comment --comment "plexd forward plexd0 plexd0" -j ACCEPT`, and `sudo iptables -D` with the same rule deletes it.

## Privileges

The guard needs `CAP_NET_ADMIN` for nftables and for the legacy getsockopt, and `CAP_NET_RAW` for the raw socket of the legacy read. The shipped `plexd.service` grants both. Without `CAP_NET_RAW`, on a host with a legacy `filter` table, the legacy read fails and logs `host firewall legacy iptables unreadable`, and the nftables part goes on.

## Dependencies

| Package | Usage |
|---|---|
| `github.com/google/nftables` | `ListChains`, `GetRules`, `InsertRule`, `DelRule` and the change monitor |
| `github.com/google/nftables/expr` | The expressions a rule is read from and the accept is written with |
| `github.com/google/nftables/userdata` | The rule comment |
| `golang.org/x/sys/unix` | The raw socket and the getsockopt of the legacy read |

## Tests

The unit tests need no privilege. `eval_test.go` has no build tag and runs on every platform: an empty base chain evaluates to its policy (drop, accept, and accept for no policy); Docker's chain set gives `drop` with target `DOCKER-USER` for `plexd0` to `plexd0`, and `accept` once `DOCKER-USER` holds an interface accept in either encoding; a NUL-free prefix, `neq` and an `iif` index condition; a rule with a `ct`, payload, `lookup`, `limit` or non-comment xt match never matches, and neither does a jump to a missing chain; `reject` and the xt `REJECT` target drop and the xt `LOG` target goes on; `goto` returns past its caller, `return` in a base chain applies the policy, nesting beyond 16 gives `unknown`, and a rule commented `plexd forward` is skipped. For the input port it checks `meta l4proto`, the destination port and the source prefix under `eq` and `neq`, with a mask or none and in both families, a partial overlap that holds neither way, a forward direction that none of these conditions holds for, and a rule commented `plexd uplink` that is skipped.

`nftables_linux_test.go` pins the accept of an `ip` and an `inet` table, expression by expression with the comment TLV, and `ownTable`, and the input port's accept for both families, its `rule` command, the reading back of its comment and the listing of input base chains. `legacy_linux_test.go` feeds the reader byte fixtures through its `names` file and `getsockopt` seam: no getsockopt without a `filter` line, Docker's `FORWARD` and `DOCKER-USER` in a blob, an interface accept, a rule with a source mask, a cut blob that wraps `ErrLegacyMalformed`, and an `EPERM` from getsockopt. `guard_linux_test.go` runs the guard against an in-memory ruleset behind its `nftConn` seam, with fakes for the change watch, the legacy table and the interfaces: the reasons and their precedence, one insert across three checks over an unchanged ruleset, the start sweep, `Remove` and `Close`, a failing listing, the sort and the truncation at 1,030 directions, the Warn line's `rule`, the event filter and the 1 s settle, a closed event channel and a failed subscribe. For the input port it covers an `inet` input chain, the families of `ip`, `ip6` and `inet` tables, an operator's accept, a changed port and a removed one, a port without sources or interfaces, the three reasons with their Warn lines, `Close`, the start sweep and an accept that a later drop shadows.

`TestGuard_Real` (`guard_real_linux_test.go`) drives the real kernel. It runs only with `PLEXD_TEST_REAL_LINKS=1` and an effective uid of 0, as `TestAreaForwarding_Real` does. It builds network namespaces A, M and B with veth pairs `hfa`-`hfma` and `hfmb`-`hfb` and forwarding on in M, creates foreign tables in M with google/nftables, and runs the guard with `InNetns` pointed at M and the paths `hfma` to `hfmb` and back. A TCP probe from A to B shows whether traffic passes. It covers a foreign `ip filter` FORWARD drop with `DOCKER-USER`, which one check opens at the head of `DOCKER-USER`; the head of `FORWARD` without `DOCKER-USER`; an `inet` table, whose accept starts with `meta nfproto ipv4`; a deleted and recreated table repaired within 3 s under an interval of 1 h; `Open: false`, which reports `opening_disabled` and leaves the probe unanswered; an operator's interface accept, which makes the guard insert and report nothing; `Close`, which leaves no `plexd forward` rule; and a legacy `FORWARD` with policy drop, which reports `legacy_backend` while `iptables-legacy-save` prints the same table before and after, until an `iptables-legacy -I FORWARD -i hfma -o hfmb -j ACCEPT` clears that direction; and a check in a namespace without a legacy `filter` table, whose `ip_tables_names` lists none before and after it, so the legacy read never creates the table. Two subtests serve a TCP port in M behind an `inet fw` input chain with policy drop: with `Open` on, `SetInputPort` makes one check insert the accept at the head of that chain and the port answers from A, a recreated table is repaired from its change events, and `Close` leaves the chain empty; with `Open: false` the guard logs the Warn with the `nft insert rule` command and the port stays closed. The legacy subtest runs `iptables-legacy` inside M and fails, rather than skips, when the binary is missing under the gate. The links and tables live in the test's own namespaces, never in the host's, which may run a live plexd.

`TestAreaForwarding_Real` in `./internal/bridge/` has a subtest, `a foreign forward drop is opened`, that adds a foreign `ip filter` FORWARD drop in the forwarding namespace and wants the probe answered only after the guard's check (see [Tests of the Area routes](./wireguard.md#tests-of-the-area-routes)).

Locally, with the `iptables` package installed for `iptables-legacy`:

```bash
sudo PLEXD_TEST_REAL_LINKS=1 go test -run '^TestGuard_Real$' ./internal/hostfw/
```

On a host that runs a live plexd, run it in a privileged `ubuntu:24.04` container with `--network none` and the `iptables` package, so a call that misses the test's namespaces meets the container's ruleset and not the host's. CI runs it in the step "Run privileged Linux tests", which installs `iptables` when `iptables-legacy` is missing and fails unless its log holds `--- PASS: TestGuard_Real`; see [CI Workflow](../development/ci-workflow.md). The systemd suite's phase 20 runs the guard on a bridge that is also an acting border Node, against an `ip filter` table shaped as Docker's (see [Systemd E2E Test](../development/systemd-e2e-test.md#_20-forwarding-between-areas-on-a-border-node)).
