---
title: Bridge Mode
package: internal/bridge
feature: PXD-0011
---

# Bridge Mode

The `internal/bridge` package manages bridge mode routing between a WireGuard mesh interface and an access-side network interface. A bridge node acts as a gateway, forwarding traffic from the mesh to external subnets reachable via the access interface.

All OS-level routing and forwarding operations go through a `RouteController` interface, enabling full unit testing without root privileges or kernel configuration.

## Data Flow

![Traffic between the mesh peers and the subnets of the external network passes in both directions through the WireGuard interface plexd0, the IP forwarding and NAT of the host kernel, and the access-side interface eth1. Beside the path, the Bridge Manager carries no packets: through the RouteController it programs IP forwarding with sysctl and NAT with nftables.](../../diagrams/bridge-mode-data-flow.svg)

Access-subnet routes come from **local YAML config** (`Config.AccessSubnets`), programmed by the `Manager` at bridge setup via `RouteController`. The old `bridge_config` block (`access_subnets`/`enable_nat`/`enable_forwarding`) no longer rides the state snapshot, and the top-level bridge routes reconcile handler has been removed. The snapshot's `bridge` subtree carries only the five feature children (`relay`, `user_access`, `ingress`, `site_to_site`, `desktop_relay`), each reconciled by its own handler. `HandleBridgeConfigUpdated` still triggers an immediate reconciliation on `bridge_config_updated` SSE events.

## Config

`Config` holds bridge mode parameters passed to the `Manager` constructor.

| Field             | Type       | Default | Description                                         |
|-------------------|------------|---------|-----------------------------------------------------|
| `Enabled`         | `bool`     | `false` | Whether bridge mode is active                       |
| `AccessInterface` | `string`   | —       | Access-side network interface name                  |
| `AccessSubnets`   | `[]string` | —       | CIDR subnets reachable via the access interface     |
| `EnableNAT`       | `*bool`    | `true`  | Whether NAT masquerading is applied on the access interface (nil = true) |

```go
cfg := bridge.Config{
    Enabled:         true,
    AccessInterface: "eth1",
    AccessSubnets:   []string{"10.0.0.0/24", "192.168.1.0/24"},
}
cfg.ApplyDefaults() // EnableNAT nil defaults to true via natEnabled()
if err := cfg.Validate(); err != nil {
    log.Fatal(err) // rejects empty interface, empty subnets, invalid CIDR
}
```

### Validation Rules

Validation is skipped entirely when `Enabled` is `false`.

| Field             | Rule                             | Error Message                                                    |
|-------------------|----------------------------------|------------------------------------------------------------------|
| `AccessInterface` | Must not be empty when enabled   | `bridge: config: AccessInterface is required when enabled`       |
| `AccessSubnets`   | At least one required when enabled | `bridge: config: at least one AccessSubnet is required when enabled` |
| `AccessSubnets`   | Each must be valid CIDR          | `bridge: config: invalid CIDR "...": ...`                        |

## RouteController

Interface abstracting OS-level routing and forwarding operations. The package has three production implementations: [`NetlinkRouteController`](./netlink-route-controller.md) on Linux (`route_linux.go`), and `DarwinRouteController` and `WindowsRouteController` on macOS and Windows (`route_darwin.go`, `route_windows.go`, described in [macOS & Windows Route Controllers](./route-controllers-macos-windows.md)).

`plexd up` builds one route controller on every node, in bridge mode or not: the WireGuard manager routes the `routed_subnets` of the peers through the mesh interface with its `AddRoute` and `RemoveRoute` (see [Routed subnets](../networking/wireguard.md#routed-subnets)). In bridge mode the `Manager`, the user access manager and the site-to-site manager share that instance.

```go
type RouteController interface {
    EnableForwarding(meshIface, accessIface string) error
    DisableForwarding(meshIface, accessIface string) error
    AddRoute(subnet, iface string) error
    RemoveRoute(subnet, iface string) error

    NATController
}

type NATController interface {
    AddNATMasquerade(iface string) error
    RemoveNATMasquerade(iface string) error
}
```

The NAT methods are a separate interface because the macOS and Windows controllers do not implement them: pf and the Windows Filtering Platform own those rules, so both delegate to a backend passed to their constructor.

| Method               | Description                                                |
|----------------------|------------------------------------------------------------|
| `EnableForwarding`   | Enables IP forwarding between mesh and access interfaces   |
| `DisableForwarding`  | Reverses the forwarding setup                              |
| `AddRoute`           | Adds a route for a CIDR subnet via the given interface     |
| `RemoveRoute`        | Removes the route for a CIDR subnet                        |
| `AddNATMasquerade`   | Configures NAT masquerading for bridge egress               |
| `RemoveNATMasquerade`| Removes NAT masquerading from the given interface          |

All methods must be idempotent: repeating an already-applied operation returns `nil`.

`AddNATMasquerade` returns an error wrapping `ErrNATUnavailable` on a controller built without a NAT backend. `cmd/plexd/cmd/up_darwin.go` and `up_windows.go` supply one — the pf and WFP firewall controllers — so NAT works on all three platforms; see [pf & WFP Firewall Controllers](../networking/pf-wfp-firewall.md#nat). Linux and macOS scope the translation to the given interface; Windows scopes it by the mesh source prefix and ignores the name.

## Manager

Central coordinator for bridge mode routing lifecycle.

### Constructor

```go
func NewManager(ctrl RouteController, cfg Config, logger *slog.Logger) *Manager
```

- Applies config defaults via `cfg.ApplyDefaults()`
- Initializes an empty `activeRoutes` map

### Methods

| Method              | Signature                             | Description                                                    |
|---------------------|---------------------------------------|----------------------------------------------------------------|
| `Setup`             | `(meshIface string) error`            | Enables forwarding, adds routes, configures NAT               |
| `Teardown`          | `() error`                            | Removes all routes, NAT, and forwarding; aggregates errors    |
| `UpdateRoutes`      | `(subnets []string) error`            | Diffs desired vs active routes; adds/removes incrementally    |
| `BridgeStatus`      | `() *api.BridgeInfo`                  | Returns status for heartbeat; nil when inactive               |
| `BridgeCapabilities`| `() map[string]string`                | Returns a map that describes the bridge configuration; nil when disabled. Nothing in `plexd up` calls it |

### Lifecycle

```go
logger := slog.Default()

// Create manager with a RouteController implementation
mgr := bridge.NewManager(ctrl, bridge.Config{
    Enabled:         true,
    AccessInterface: "eth1",
    AccessSubnets:   []string{"10.0.0.0/24"},
    EnableNAT:       bridge.BoolPtr(true), // nil defaults to true
}, logger)

// Setup bridge routing
if err := mgr.Setup("plexd0"); err != nil {
    log.Fatal(err)
}

// Report bridge status in heartbeats
status := mgr.BridgeStatus() // &api.BridgeInfo{Enabled: true, ...}

// Route updates driven by reconciliation
mgr.UpdateRoutes([]string{"10.0.0.0/24", "192.168.1.0/24"}) // adds new subnet
mgr.UpdateRoutes([]string{"192.168.1.0/24"})                 // removes old subnet

// Graceful shutdown
if err := mgr.Teardown(); err != nil {
    logger.Warn("bridge teardown failed", "error", err)
}
```

### Setup Sequence

1. `EnableForwarding(meshIface, accessIface)` — enable IP forwarding between interfaces
2. `AddRoute(subnet, accessIface)` — for each configured subnet
3. `AddNATMasquerade(accessIface)` — only if `Config.EnableNAT` is not explicitly `false`

When `Config.Enabled` is `false`, `Setup` is a no-op.

### Setup Rollback

If a route addition or NAT configuration fails during `Setup`:

1. All previously added routes are removed
2. Forwarding is disabled
3. Active routes are cleared
4. The original error is returned, wrapped with `bridge: setup:` prefix

This ensures no partial configuration is left behind on failure.

### Teardown

Teardown removes all bridge state regardless of individual failures:

1. Remove all active routes
2. Remove NAT masquerade (if configured)
3. Disable forwarding

Errors are aggregated via `errors.Join` — cleanup continues even when individual operations fail. Calling `Teardown` when the bridge is inactive is a no-op.

### UpdateRoutes

Incrementally updates routes by diffing desired subnets against the active set:

1. **Remove stale routes** — subnets in `activeRoutes` but not in the desired set
2. **Add new routes** — subnets in the desired set but not in `activeRoutes`

Unchanged routes are not touched. Errors are aggregated via `errors.Join`. On failure, the route is left in its current state (stale route stays active, new route stays absent) and the error is returned.

### Error Prefixes

| Method        | Prefix                              |
|---------------|-------------------------------------|
| `Setup`       | `bridge: setup: `                   |
| `Teardown`    | (aggregated, no prefix)             |
| `UpdateRoutes`| (aggregated, no prefix)             |

### Logging

All log entries use `component=bridge`.

| Level   | Event                      | Keys                                                   |
|---------|----------------------------|--------------------------------------------------------|
| `Info`  | Bridge mode configured     | `mesh_iface`, `access_iface`, `subnets`, `nat`        |
| `Error` | Route add/remove failed    | `subnet`, `error`                                      |
| `Error` | NAT masquerade failed      | `error`                                                |
| `Error` | Forwarding operation failed| `error`                                                |

## Access-Subnet Routes

Access-subnet routes are **not** reconciled from the control plane. The `Manager`
programs them once from local `Config.AccessSubnets` when `Setup(meshIface)` runs,
adding each subnet via `RouteController` (with rollback on partial failure) and
tracking them as active routes. The former top-level `bridge.ReconcileHandler`
that fed `desired.BridgeConfig.AccessSubnets` into `Manager.UpdateRoutes` has been
removed together with the `bridge_config` block. `Manager.UpdateRoutes` remains
available for programmatic route changes but is no longer wired into the
reconciliation loop.

## HandleBridgeConfigUpdated

Factory function returning an `api.EventHandler` for real-time bridge configuration updates via SSE.

```go
func HandleBridgeConfigUpdated(trigger ReconcileTrigger) api.EventHandler
```

When a `bridge_config_updated` SSE event is received, the handler calls `trigger.TriggerReconcile()` to request an immediate reconciliation cycle. The event payload is not parsed — any bridge config update triggers a full reconcile.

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
dispatcher.Register(api.EventBridgeConfigUpdated, bridge.HandleBridgeConfigUpdated(reconciler))
```

## Integration Points

### Reconciliation Loop

The bridge feature sub-handlers plug into `internal/reconcile` alongside the WireGuard and policy handlers. There is no longer a top-level bridge handler. `plexd up` registers the relay handler whenever bridge mode runs, with `bridgeMgr.Relay()`, which is nil when `bridge.relay_enabled` is false, and `bridgeMgr.RelayStatusTracker()`, in which the handler records the relay's state for the [relay status report](nat-relay.md#relay-status-report). Without a relay the handler only warns and records `not_consented` when a pull enables the relay (see [NAT Relay](nat-relay.md#relayreconcilehandler)). The ingress handler is also registered whenever bridge mode runs, with a nil ingress manager on a bridge that opts out with `bridge.ingress_enabled: false`, where it only warns when a pull enables ingress with rules (see [IngressReconcileHandler](public-ingress.md#ingressreconcilehandler)). The handler gets nil there also when the desktop relay holds an ingress manager for its claim. The ingress secret inventory handler is registered only when the ingress manager serves rules. `DesktopRelayReconcileHandler` follows right after the ingress handler, with the desktop relay, which is nil on a bridge that opts out with `bridge.desktop_relay_enabled: false`, where the handler touches nothing (see [DesktopRelayReconcileHandler](desktop-relay.md#desktoprelayreconcilehandler)). The reconciler calls its handlers in the order they were registered, and the ingress handler must run first: a cycle applies the rules before the relay sets its claim on the same listeners, so a port the rules freed is reported free in the same cycle. The user access handlers follow the same pattern: the reconcile handler runs whenever bridge mode does, with a nil user access manager on a bridge that opts out with `bridge.user_access_enabled: false`, and the pull handler only when the manager exists (see [UserAccessReconcileHandler](user-access-integration.md#useraccessreconcilehandler)). So do the site-to-site handlers: `SiteToSiteReconcileHandler` runs whenever bridge mode does, with a nil site-to-site manager on a bridge that opts out with `bridge.site_to_site_enabled: false`, where it only warns when a pull enables tunnels, and `SiteToSitePullHandler` only when the manager exists (see [SiteToSiteReconcileHandler](site-to-site-vpn.md#sitetositereconcilehandler)):

```go
r := reconcile.NewReconciler(client, reconcile.Config{}, logger)
r.RegisterHandler(wireguard.ReconcileHandler(wgMgr))
r.RegisterDispatchHandler(policy.DispatchHandler(enforcer, "plexd0"))
r.RegisterHandler(bridge.RelayReconcileHandler(bridgeMgr.Relay(), bridgeMgr.RelayStatusTracker(), logger)) // relay may be nil
if ingressRules != nil {
    r.RegisterDispatchHandler(bridge.IngressSecretInventoryHandler(ingressRules))
}
r.RegisterHandler(bridge.IngressReconcileHandler(ingressRules, logger)) // ingressRules is nil on an opted-out bridge
r.RegisterHandler(bridge.DesktopRelayReconcileHandler(desktopRelay, logger)) // after the ingress handler; desktopRelay may be nil
if uaMgr != nil {
    r.RegisterDispatchHandler(bridge.UserAccessPullHandler(uaMgr))
}
r.RegisterHandler(bridge.UserAccessReconcileHandler(uaMgr, logger)) // uaMgr is nil on an opted-out bridge
if s2sMgr != nil {
    r.RegisterDispatchHandler(bridge.SiteToSitePullHandler(s2sMgr))
}
r.RegisterHandler(bridge.SiteToSiteReconcileHandler(s2sMgr, logger)) // s2sMgr is nil on an opted-out bridge
```

### SSE Real-Time Updates

`HandleBridgeConfigUpdated` triggers reconciliation when the control plane pushes a `bridge_config_updated` event. The reconciliation cycle then pulls fresh state and re-evaluates the five bridge subtrees.

### Control Plane Types

| Type                           | Package        | Usage                                                     |
|--------------------------------|----------------|-----------------------------------------------------------|
| `api.BridgeSnapshot`           | `internal/api` | The snapshot `bridge` subtree (`relay`, `user_access`, `ingress`, `site_to_site`, `desktop_relay`) |
| `api.BridgeInfo`               | `internal/api` | Bridge status reported in heartbeats                      |
| `api.NodeStateSnapshot`        | `internal/api` | Desired-state envelope (contains `Bridge`)                |
| `api.HeartbeatRequest`         | `internal/api` | Heartbeat payload (contains `BridgeInfo`)                 |
| `api.Envelope`                 | `internal/api` | SSE event wrapper                                         |
| `api.EventBridgeConfigUpdated` | `internal/api` | Event type constant `"bridge_config_updated"`             |

### Heartbeat Reporting

Use `BridgeStatus()` to include bridge state in heartbeats:

```go
heartbeat := api.HeartbeatRequest{
    Bridge: bridgeMgr.BridgeStatus(), // nil when inactive
}
```

### Bridge Capabilities Map

`BridgeCapabilities()` returns a map that describes the bridge configuration. `plexd up` does not call it: `POST /v1/register` carries no capabilities, and the capability manifest (`PUT /v1/nodes/{node_id}/capabilities`) has no bridge member.

```go
caps := bridgeMgr.BridgeCapabilities()
// Returns map: {"bridge": "true", "access_interface": "eth1", "access_subnet_0": "10.0.0.0/24"}
// Returns nil when bridge mode is disabled
```

### Graceful Shutdown

Call `Teardown()` on context cancellation to remove all bridge routing:

```go
<-ctx.Done()
if err := bridgeMgr.Teardown(); err != nil {
    logger.Warn("bridge teardown failed", "error", err)
}
```
