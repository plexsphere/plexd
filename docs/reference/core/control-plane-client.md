---
title: Control Plane Client
package: internal/api
feature: PXD-0001
---

# Control Plane Client

The `internal/api` package provides the Go client for communicating with the Plexsphere control plane. It handles HTTPS request/response calls, SSE event streaming, automatic reconnection with exponential backoff, and event dispatching.

## Config

`Config` holds connection parameters passed to the client constructor. The package reads no configuration file; loading one is the caller's responsibility. The only files it opens are the proxy's password file (`ProxyPasswordFile`) and CA bundles, read by `LoadRootCAs`: the ones `TLSCAFile` and `ProxyCAFile` name, and those of the local endpoints (`LocalEndpointConfig.TLSCAFile`).

| Field                   | Type            | Default | Description                                    |
|-------------------------|-----------------|---------|------------------------------------------------|
| `BaseURL`               | `string`        | —       | Control plane API base URL (required)          |
| `TLSInsecureSkipVerify` | `bool`          | `false` | Disable TLS certificate verification. For a private CA, set `TLSCAFile` instead. Cannot be used with `ProxyURL`, `Uplinks`, `PinnedKeys` or an explicit `Discovery.Enabled`, and while it is set no uplink route is ranked and none is discovered (see [Paths to the Control Plane](#paths-to-the-control-plane)) |
| `TLSCAFile`             | `string`        | —       | PEM file whose certificates the client trusts in addition to the system roots (YAML `tls_ca_file`). Mutually exclusive with `TLSInsecureSkipVerify`; see [CA bundle](configuration.md#ca-bundle) |
| `ProxyURL`              | `string`        | —       | HTTP proxy that route 0 goes through, as a CONNECT tunnel (YAML `proxy_url`). Empty means a direct connection. `SetProxy` replaces it while the client runs, and `SetProxy(nil)` restores it; see [HTTP Proxy](#http-proxy) |
| `ProxyCAFile`           | `string`        | —       | PEM file whose certificates the client trusts for an `https` proxy in addition to the system roots, and not for the control plane (YAML `proxy_ca_file`) |
| `ProxyPasswordFile`     | `string`        | —       | File whose content replaces the password in `ProxyURL` (YAML `proxy_password_file`) |
| `Uplinks`               | `[]UplinkConfig` | —      | Uplink Nodes the client may reach the control plane through, ranked after route 0 (YAML `uplinks`), at most 16. They need an `https` `BaseURL`; see [Paths to the Control Plane](#paths-to-the-control-plane) and [Uplink Nodes](configuration.md#uplink-nodes) |
| `Discovery`             | `DiscoveryConfig` | enabled | The discovery of uplink Nodes (YAML `discovery`): `Enabled *bool`, `nil` for on. `DiscoveryPossible()` reports whether the client can discover at all: an `https` `BaseURL` and no `TLSInsecureSkipVerify`. `DiscoveryActive()` reports whether it runs: enabled and possible. `plexd up` and `plexd join` hand the client a discoverer only then, and `plexd up` sets or removes it again when a delivered `discovery_enabled` changes the switch; see [Paths to the Control Plane](#paths-to-the-control-plane) and [Uplink discovery](configuration.md#uplink-discovery) |
| `PinnedKeys`            | `[]string`      | —       | Pins of keys in the control plane's certificate chain (YAML `pinned_keys`), at most `MaxPinnedKeys` (8): each the SHA-256 of a certificate's SubjectPublicKeyInfo in padded standard base64, 44 characters. Empty means no pins. They need an `https` `BaseURL`; see [Control Plane Key Pins](#control-plane-key-pins) |
| `ConnectTimeout`        | `time.Duration` | `10s`   | TCP connection timeout. Bounds the ordinary dial, the [dial fallback](#dial-fallback) and the connect to each address of an uplink Node each |
| `RequestTimeout`        | `time.Duration` | `30s`   | Full HTTP request/response timeout; bounds only the setup of the SSE stream. It also bounds every step of a dial after its TCP connect: the TLS handshake with an `https` proxy or an uplink listener, the CONNECT exchange, and the control plane's TLS handshake |
| `SSEIdleTimeout`        | `time.Duration` | `90s`   | Max idle time before SSE reconnect; the only bound on an open stream. Must not be negative |
| `SSEReprobeInterval`    | `time.Duration` | `10m`   | How often pull-only delivery re-probes a descoped SSE endpoint |

```go
cfg := api.Config{
    BaseURL:               "https://api.plexsphere.com",
    TLSInsecureSkipVerify: false,
    TLSCAFile:             "/etc/plexd/control-plane-ca.pem", // optional: a private CA
}
cfg.ApplyDefaults() // sets zero-valued timeouts to defaults
if err := cfg.Validate(); err != nil {
    log.Fatal(err)
}
```

`Validate` refuses `TLSCAFile` together with `TLSInsecureSkipVerify` with `api: config: tls_ca_file and tls_insecure_skip_verify are mutually exclusive`. It does not open the file; the constructor does. It refuses `TLSInsecureSkipVerify` with a proxy, with `api: config: tls_insecure_skip_verify cannot be used with proxy_url`, and with `Uplinks`, with `api: config: tls_insecure_skip_verify cannot be used with uplinks`: without verification, whatever sits on the path holds the TLS session with the control plane and could read and change every request, the NSK bearer included. Then it checks `PinnedKeys` and returns the first of the five errors that [Control Plane Key Pins](#control-plane-key-pins) lists. After that it checks the proxy settings and returns the first of the nine errors that [HTTP proxy](configuration.md#http-proxy) lists, such as `api: config: proxy_url needs an https base_url`. It opens neither proxy file, and no error repeats `ProxyURL`, which can hold a password. An error of `url.Parse` would, so `Validate` drops that error instead of wrapping it. Then it checks `Uplinks` and returns the first of the errors that [Uplink Nodes](configuration.md#uplink-nodes) lists, such as `api: config: uplinks need an https base_url`. It opens no secret file. Last, for an explicit `Discovery.Enabled` of `true` alone, it refuses `TLSInsecureSkipVerify` with `api: config: tls_insecure_skip_verify cannot be used with discovery` and a `BaseURL` that is not `https` with `api: config: discovery needs an https base_url`; see [Uplink discovery](configuration.md#uplink-discovery).

## ControlPlane

`ControlPlane` is the core HTTP client. It manages authentication, JSON serialization, request/response compression, and error mapping.

### Constructor

```go
func NewControlPlane(cfg Config, version string, logger *slog.Logger) (*ControlPlane, error)
```

- Applies config defaults and validates
- Loads the CA bundle with `LoadRootCAs(cfg.TLSCAFile, logger)`, which returns the host's system roots plus the certificates in the file. An empty `TLSCAFile` returns a nil pool, which `crypto/tls` reads as the system roots alone. A file that cannot be read or holds no certificate fails the constructor with `api: config: tls_ca_file: read CA file: …` or `api: config: tls_ca_file: no certificate found in CA file <path>`. With a file set it logs `control plane CA bundle loaded` at Info with `path`. A host whose system pool cannot be loaded gets the Warn `system certificate pool unavailable, trusting only the CA file` with `path` and `error`, and the client trusts the file alone. See [CA bundle](configuration.md#ca-bundle)
- Decodes the `PinnedKeys`. With any, it logs `control plane key pins loaded` at Info with `count`. See [Control Plane Key Pins](#control-plane-key-pins)
- Installs the [dial fallback](#dial-fallback) as the dialer of route 0
- Builds the uplink routes of `Uplinks`: each `node_id` lowercased, a missing `priority` read as `100`, the fingerprint decoded, and the secret read from `access_key.secret_file` without its trailing line ends. A file that cannot be read fails the constructor with `api: config: uplinks[<i>]: access_key: secret_file: …`, wrapping the error of `os.ReadFile`, and one that holds no valid secret with `api: config: uplinks[<i>]: access_key: secret_file: <path> holds no secret of 32 to 256 bytes of 0x21 to 0x7E`. The error never quotes the file's content
- For an `https` `BaseURL`, sets the transport's `DialTLSContext` to the client's own dial, which takes the [ranked paths](#paths-to-the-control-plane) and runs the control plane's TLS handshake itself. An `http` `BaseURL`, which `Validate` admits only without a proxy and without uplinks, keeps the dial of `net/http`
- Configures TLS (TLS 1.2 at least, `InsecureSkipVerify`, and the loaded pool as `RootCAs`), connect timeout, request timeout (`ConnectSSE` and `OpenSessionConnection` send through a copy without the request timeout, see [SSE Stream](#sse-stream))
- With `ProxyURL` set, sets up the [HTTP proxy](#http-proxy). A password file that cannot be read or is empty fails the constructor with `api: config: proxy_password_file: read password file: …` or `api: config: proxy_password_file: <path> is empty`, and a proxy CA file that cannot be loaded fails it with `api: config: proxy_ca_file: …`. It logs `control plane reached through an HTTP proxy` at Info with `proxy`, the URL with its password as `xxxxx`, and with `proxy_ca_file` when one is set
- Sets `User-Agent: plexd/{version}` on all requests
- Gzip-compresses request bodies larger than 1 KiB **on the three observability ingest operations only** — they are the ones whose contract accepts `Content-Encoding: gzip`. Every other handler decodes the body as it arrives, so a compressed one is read as JSON and refused with `400`, naming the gzip magic byte as `invalid character '\x1f'`.
- Transparently decompresses gzip responses

### HTTP Proxy

With `ProxyURL` set, route 0 goes through the proxy. The constructor makes `proxy` the subject of the dial fallback and calls `useProxy`, which returns the route. The client dials it itself, in the transport's `DialTLSContext`, so every request on route 0 goes through the proxy, the SSE stream, the session WebSocket and the upload of execution output included. The transport's `Proxy` and `OnProxyConnectResponse` stay `nil` with or without a proxy, and the client reads no proxy variable of the environment. `SetProxy` replaces route 0's proxy while the client runs, and the route it builds works as the table below says (see [A proxy set while the client runs](#setproxy)).

| Step | What the client does |
|------|----------------------|
| First hop | Dials the proxy through the [dial fallback](#dial-fallback). For an `https` proxy it then runs a TLS handshake under a configuration of its own: TLS 1.2 at least, the host of the dialed address as the server name, no ALPN, and the pool that `LoadRootCAs(cfg.ProxyCAFile, logger)` returns. That address holds the proxy's host in the ASCII form a certificate names, also for an internationalized name in `ProxyURL`. The control plane's settings never verify the proxy. A failure returns a `*net.OpError` whose `Op` is `proxyconnect` |
| CONNECT | Sends `CONNECT` with the control plane's `host:port` and the `Host` header, and the URL's userinfo, with the password from `ProxyPasswordFile` when one is set, as `Proxy-Authorization: Basic`. Any answer other than `200` returns a [`*ProxyConnectError`](#error-types) |
| Control plane | Runs the control plane's TLS handshake inside the tunnel under `TLSClientConfig`, with the base URL's host as the server name and no ALPN, as on a direct connection, so the proxy forwards ciphertext |
| Subject of the dial fallback | `proxy` instead of `control plane`, because the name the client resolves is the proxy's. The proxy resolves the control plane's name |

A new connection costs one CONNECT round trip more, and one more TLS handshake for an `https` proxy. The transport reuses connections as before, so the cost is not per request. The direct connection is not ranked beside the proxy, so there is no fallback to it; the routes after the proxy are uplink Nodes (see [Paths to the Control Plane](#paths-to-the-control-plane)). A delivered proxy that does not reach the control plane is undone by the agent settings manager, not by the client (see [Trial and rollback](agent-settings.md#trial-and-rollback)).

`Path() ControlPlanePath` returns the path of the active route: `{Kind: ControlPlanePathDirect}` (`direct`) or `{Kind: ControlPlanePathProxy}` (`proxy`) for route 0, and `{Kind: ControlPlanePathUplink, UplinkNodeID: <id>}` (`uplink`) for an uplink Node. Before the first dial it is route 0's, and a `SetProxy` that changes route 0's kind while route 0 is active changes it at once. It is one atomic load, safe for concurrent use, and never names the proxy or an address: no URL, host or credentials. `plexd up` reads it for every heartbeat and sends it as the `control_plane_path` member (see [Request Payload](heartbeat-service.md#request-payload)), so the heartbeat names the path the client moved to since the last one.

`net/http` detaches a dial from the request that started it. The end of a request, at `RequestTimeout` for example, therefore ends the caller's wait and not the dial. The client bounds each dial itself: `ConnectTimeout` bounds the TCP connect, and `RequestTimeout` every step after it, the TLS handshake with an `https` proxy or an uplink listener, the CONNECT exchange and the control plane's TLS handshake, as a deadline on the connection that is cleared once the control plane's handshake is done. Without that bound, each attempt against a proxy that accepts connections and never answers would leave a goroutine and a socket behind. A non-positive `RequestTimeout` sets no bound, as for `http.Client`.

`RedactProxyURL(raw string) string` returns a proxy URL for output that leaves the node, such as the `config.dump` action: the password reads `xxxxx`, an empty string stays empty, and a string that does not parse as a URL becomes `[REDACTED]`.

#### A proxy set while the client runs {#setproxy}

```go
type ProxyOverride struct {
    URL      string // http or https; may name a user, never a password
    CABundle []byte // PEM certificates trusted for an https proxy
    Password string // presented with the URL's user; never logged
}

func (c *ControlPlane) CheckProxy(p ProxyOverride) error
func (c *ControlPlane) SetProxy(p *ProxyOverride) error // nil restores the configured route 0
```

The [agent settings](agent-settings.md#applying) deliver a proxy for route 0 in the pull, and `plexd up` applies it through these two methods. Both are safe for concurrent use.

`CheckProxy` reports why `SetProxy` would refuse `p`, and returns nil when it would take it. It applies the rules of `api.proxy_url` to `p.URL` and the bounds of the agent contract, and returns the first of these errors:

| Condition | Error |
|---|---|
| `URL` is longer than 512 bytes | `proxy url is longer than 512 bytes` |
| `URL` does not parse | `proxy url is not a valid URL` |
| The scheme is not `http` or `https` | `proxy url: scheme "<scheme>" is not supported, want http or https` |
| The URL has no host | `proxy url has no host` |
| The URL carries a path other than `/`, a query or a fragment | `proxy url must not carry a path, query or fragment` |
| The client's `BaseURL` is not `https` | `proxy url needs an https base_url` |
| The client skips the verification of the control plane's certificate | `tls_insecure_skip_verify is set` |
| The URL carries a password | `proxy url carries a password` |
| `Password` is set and the URL names no user | `proxy password needs a user name in the proxy url` |
| `CABundle` is larger than 6144 bytes | `proxy ca bundle is larger than 6144 bytes` |
| `CABundle` is set and the URL is `http` | `proxy ca bundle needs an https proxy url` |
| `CABundle` holds no certificate | `proxy ca bundle holds no certificate` |

No message repeats the URL or the password, so the agent settings manager reports the message as it is, as the `detail` of an `invalid` proxy. `CheckProxy` refuses every proxy on a client that skips the verification of the control plane's certificate, because the proxy would hold the control plane's TLS session.

`SetProxy(p)` makes `p` route 0's proxy in place of the one `ProxyURL` names, or of the direct connection. A `p` that `CheckProxy` refuses returns that error and changes nothing. It builds the route as the constructor builds the configured one: a dial fallback of its own with the subject `proxy`, each TCP connect bounded by `ConnectTimeout`; the CONNECTs carry `Proxy-Authorization: Basic` of the URL's user and `p.Password`; an `https` proxy is verified against the system roots and the certificates of `CABundle`, never against the control plane's settings, and the bundle never verifies the control plane. A host whose system pool cannot be loaded trusts the bundle alone and logs Warn `system certificate pool unavailable, trusting only the CA bundle` with `error`. `SetProxy(nil)` returns route 0 to what `NewControlPlane` built from the configuration: the configured proxy, with the password of `ProxyPasswordFile`, or the direct connection.

Route 0's kind, proxy and dialer sit together in one value behind an atomic pointer, which `dialRoute0` and [`DialTunnel`](#dialtunnel) load once per call, so no dial mixes the old proxy with the new. Under the paths' lock, `SetProxy` stores the new value and replaces route 0 with a new route of its kind, `direct` or `proxy`. The new route is the active route when route 0 was, and an uplink route that is active stays active. The failure of the old route 0 is forgotten, so a failure of the new one logs `control plane path failed` again. `SetProxy` then closes the transport's idle connections, so a connection on the replaced route 0 is not used for another request (see [Connections on an earlier path](#paths-to-the-control-plane)), and wakes `RunPathProbe`, which tries route 0 at once while an uplink route is active. Last it logs which way route 0 now takes:

| Level | Message | Keys |
|-------|---------|------|
| `Info` | `control plane reached through an HTTP proxy` | `proxy`, the URL with its password as `xxxxx` when one applies: the configured proxy's, or the `Password` of a delivered one, which shows as `https://ops:xxxxx@proxy.example.com:3128`; and `proxy_ca_file` when `SetProxy(nil)` returns to a configured proxy that sets one |
| `Info` | `control plane reached directly` | none. `SetProxy(nil)` on a client built without `ProxyURL` |

These lines go to the logger passed to `NewControlPlane`, without a `component` key, as the constructor's line does. A delivered proxy is never written to the configuration: `ProxyURL` keeps the configured value, and a restart builds route 0 from it. A run that resumes its identity puts the delivered proxy back from the [stored settings](agent-settings.md#stored-settings) at step 4c of `plexd up`, before its first request.

### Paths to the Control Plane

The client reaches the control plane on a ranked list of routes. Route 0 is the direct connection or the proxy: the one `ProxyURL` names, or the one `SetProxy` took in its place (see [A proxy set while the client runs](#setproxy)). The routes after it are uplink Nodes: the local ones of `Uplinks`, the pull's, which `plexd up` hands the client with `SetUplinks(routes []UplinkRoute)` on every pull (see [Reaching the Control Plane Through Uplink Nodes](../networking/uplink-node.md#reaching-the-control-plane-through-uplink-nodes)), and last the ones a `Discoverer` finds on the site's network once every other route has failed (see [Discovery](#discovery) below). An uplink listener is a TLS CONNECT proxy whose key the client pins, and the control plane's TLS session runs inside its tunnel as it does inside the proxy's. All of this needs an `https` `BaseURL`.

**Ranking.** Route 0 comes first. The local and pull routes follow by `priority`, the lower first; at an equal priority a pull route comes before a local one, and then the lower `node_id`. The discovered routes come last, whatever their priority (see [Ranking discovered routes](#discovery)). A route for the node's own id, which `plexd up` sets with `SetNodeID` after registration, is never ranked: the control plane refuses a heartbeat that names the node as its own path. A retained route, one the pull no longer lists that `plexd up` keeps while it is in use, is ranked only while it is the active one. A route's identity is its kind, its `node_id`, whether it is local and whether it was discovered, so an uplink Node's pull entry, its local entry and a discovered route to it are three routes. The active route stays active across `SetUplinks` while a route of its identity is still ranked, and takes that route's addresses, port, pin and key; otherwise the top route becomes active. Every change of the active route closes the transport's idle connections, and the guard below fails a busy one at the first write of its next request, so no connection on the old route carries another request. A client built with `TLSInsecureSkipVerify` ranks no uplink route at all, discovered ones included, because without verification the uplink Node would hold the control plane's TLS session. `SetUplinks` still keeps the list it is handed, ranks none of it, and logs the Warn below when the list holds node ids other than the ones it last warned about.

**Uplink choice.** `SetUplinkChoice(ids []string)` narrows and orders the pull routes to `ids`, the node ids of an uplink choice in the order to try them. `plexd up` calls it with the `uplink_choice` the [agent settings](agent-settings.md#the-settings) deliver, and with `nil` when none is in force. With a choice the ranking is route 0, then the pull routes of the chosen nodes in the choice's order, then the local routes by `priority` and `node_id`, then the discovered routes. A pull route the choice does not name is not ranked, retained or not, and neither is a discovered route that resolves to the node of such a route (see [Ranking discovered routes](#discovery), which resolves against the routes in their rank order without the choice). A chosen node without a pull route is skipped, and a choice that names no pull route ranks none. The ids are compared in lowercase. `nil` removes the choice, and the pull routes rank by `priority` again. Like `SetUplinks` it ranks again: the active route stays active while a route of its identity is still ranked; otherwise the top route becomes active and the idle connections are closed. It wakes `RunPathProbe`. A client built with `TLSInsecureSkipVerify` keeps the choice and ranks no uplink route. It is safe for concurrent use.

**Connections on an earlier path.** A connection the client dials to the control plane's own host and port remembers the route it was made on. Once that route is no longer the active one, or `SetProxy` replaced route 0, the first write of the connection's next request closes it and fails with `api: the path to the control plane changed since the connection was made`, with nothing written. Closing the idle connections misses a connection that is busy when the path changes: `net/http` hands it back to its pool when its response ends and would reuse it. The next request on such a reused connection fails before it sends a byte, and `net/http` retries a request that wrote nothing on a reused connection on a new one, which the active route carries; every request body of the client can be sent again. A new connection whose route went stale before its first write fails its request, which is not retried. The guard checks the first write of a request only: the connection speaks HTTP/1.1, so a write that follows a read of response data starts the next request. A request whose body is still being written when the path changes finishes on the route it started on, because `net/http` does not send a request with a body again once part of it was written. A response that arrives before its request's body ended moves the check to the body's next write, and the connection's next request is then not checked. Reads never fail for the guard, so a response in progress and an event stream end as they would have. The connection of a [session WebSocket](#dialtunnel) is exempt once its upgrade succeeded, because its writes belong to a session that outlives any path change. A connection to any other host and port, such as the upload URL of an execution output, carries no guard. The guard keeps a pull on a connection of the old path from confirming a path change on trial (see [Trial and rollback](agent-settings.md#trial-and-rollback)).

**The uplink dial.** A dial on an uplink route tries its addresses in order, at its port, each with a TCP connect bounded by `ConnectTimeout`. Over the connection it runs a TLS handshake that verifies neither a chain nor a name and checks one thing: the SHA-256 of the leaf's SubjectPublicKeyInfo must equal the pinned `fingerprint`, compared in constant time. Only after the pin matched does it send `CONNECT` with the control plane's `host:port`, with `Proxy-Authorization: Basic` of the access key's name and secret when the route holds one, and then the control plane's TLS handshake inside the tunnel, verified as on route 0. A listener whose key does not match never sees a CONNECT or a key. A failed address moves the dial to the next, and when every address fails the route's error joins each address's [`*UplinkError`](#error-types), in order.

**The walk.** A dial to the control plane's own host and port takes the active route. When that fails while more than one route is ranked, the dial walks the ranking: it tries the other routes from the top and makes the first that works active, with `reason=failover`. One walk runs at a time. A dial that fails while a walk runs waits for it and then dials the route the walk found, once, and a dial whose route was replaced while it dialed dials the new active route, once. A dial `net/http` canceled starts no walk and logs nothing: closing the idle connections cancels the dial of a request that an idle connection served meanwhile, and its error says nothing about the route. When no route works, the error joins every route's error in rank order. With one ranked route the dial returns the route's error unchanged and logs nothing, as the client did before uplink Nodes, unless a discovery is due and finds a route to try (see [Discovery](#discovery)). A dial to any other host and port, such as the upload URL of an execution output or the plexd download mirror of [`DownloadRelease`](#downloadrelease), takes the active route once and never moves it: an uplink Node refuses a destination outside its list, and that refusal says nothing about the path.

**The probe.** `RunPathProbe(ctx context.Context)` returns the client to a better path. Every 60 s, and at once whenever `SetUplinks`, `SetUplinkChoice`, `SetProxy` or `SetDiscoverer(nil)` ran, it tries each route ranked above the active one in order, under the walk's lock and with the dial requests use, closes the connection, and makes the first that works active, with `reason=preferred`. While the active route is the top one it dials nothing. It never runs a discovery. It returns when `ctx` ends. `plexd up` runs it until shutdown.

The client logs the paths with `component=api`:

| Level | Message | Keys |
|-------|---------|------|
| `Warn` | `control plane path failed` | `path` (`direct`, `proxy` or `uplink`), `uplink_node_id` for an uplink route, `discovered` (`dns` or `mdns`) for a discovered route, `error`. Logged once per route, and again only after a dial on the route worked in between |
| `Info` | `control plane path changed` | `from` and `to`, each with `from_uplink_node_id` or `to_uplink_node_id` for an uplink route and `from_discovered` or `to_discovered` for a discovered one, `address` (the uplink address that carried the dial) when `to` is an uplink route, and `reason`, `failover` or `preferred` |
| `Warn` | `control plane unreachable on every path` | `paths`, the number of ranked routes, the discovered ones included. Logged once per run of walks that find no route |
| `Info` | `control plane reachable again` | `path`, and `uplink_node_id` for an uplink route and `discovered` for a discovered one. The first dial that works after that Warn |
| `Warn` | `discovered uplink Node contradicts a known one` | `uplink_node_id`, `discovered`. Logged by a discovery run for each discovered route whose node id is that of a local or pull route with another fingerprint, once per run |
| `Warn` | `uplink Nodes not used: tls_insecure_skip_verify is set` | `count`, the number of uplink Nodes the pull listed. Logged by `SetUplinks` on a client built with `TLSInsecureSkipVerify` when the list is not empty and holds other node ids than the list it last warned about |

#### Discovery

```go
// Discoverer finds uplink Nodes on the site's network for the control
// plane at controlPlane, a host:port, in the order they are to be tried.
type Discoverer interface {
    Discover(ctx context.Context, controlPlane string) []UplinkRoute
}

func (c *ControlPlane) SetDiscoverer(d Discoverer) // nil removes it and drops its routes

var discoveryInterval = 60 * time.Second // vars, so tests shorten them
var discoveryTimeout = 5 * time.Second
```

`SetDiscoverer` hands the client a `Discoverer`, which looks for uplink Nodes that no route names. A discovery run that started before the call stores nothing. `nil` removes the discoverer and drops the routes its runs found: the client ranks again without them, and when a discovered route was the active one, route 0 becomes active and the idle connections are closed. It then wakes `RunPathProbe`. A discoverer set after `nil` runs at the next failed dial. It is safe for concurrent use. `plexd up` sets the [`dnssd` discoverer](../networking/uplink-node.md#discovering-uplink-nodes) right after it builds the client, before registration, and `plexd join` does the same, both only when `api.discovery.enabled` and `DiscoveryPossible()` hold. When a delivered `discovery_enabled` changes the switch, `plexd up` calls `SetDiscoverer` again, with a new discoverer for `true` and `nil` for `false` (see [Applying a delivered setting](agent-settings.md#applying)).

**When a discovery is due.** A discovery is due when a discoverer is set, the `BaseURL` is `https`, `TLSInsecureSkipVerify` is not set, the dial that failed was to the control plane's own host and port, and no discovery started within `discoveryInterval` (60 s). It runs in two places, both under the walk's lock:

- in a walk, after every ranked route failed, before the Warn `control plane unreachable on every path`;
- in a dial whose only ranked route, route 0, failed: such a dial walks only while a discovery is due.

The path probe, [`DialTunnel`](#dialtunnel) and a dial to any other host and port never discover. A run calls `Discover` with the control plane's `host:port` as the client dials it, under `context.WithTimeout(context.WithoutCancel(ctx), discoveryTimeout)`: no request cancels it, and it ends after 5 s at most. A dial that fails while a walk runs waits for the walk and its discovery, so requests that fail together cause one run.

**After a run.** The routes the run returned replace those of the run before, and the client ranks again; a route `Discover` returns without `Discovered` set is ignored. The active route keeps its identity as it does across `SetUplinks`, and a change of the active route closes the transport's idle connections. The walk then tries each newly ranked route whose identity it has not tried, in rank order, and the first that works becomes active with `reason=failover`. When none works, the error joins every ranked route's error in rank order, followed by those of the routes it tried that are no longer ranked, and the Warn's `paths` counts every ranked route, the discovered ones included. A dial that started with one ranked route logs route 0's failure, Warn `control plane path failed`, before it tries the first discovered route. When no discovery was due, or the run found no route to try, it returns route 0's error unchanged and logs no path line.

**Ranking discovered routes.** `rankLocked` appends the discovered routes after the sorted local and pull routes, in the order `Discover` returned them, whatever their priority. It first resolves each against the local and pull routes the client holds, a retained one and one for the node's own id included, in rank order:

1. When its fingerprint equals that of one of them, it takes the `NodeID`, `KeyName` and `KeySecret` of the first such route.
2. Otherwise, when its node id is one of theirs, it is not ranked. The run logs Warn `discovered uplink Node contradicts a known one` for it, once per run.
3. Otherwise it keeps its own node id and holds no key, so the dial sends no `Proxy-Authorization`.

A discovered route for the node's own id is never ranked, nor a second discovered route of an identity already ranked, nor any discovered route while `TLSInsecureSkipVerify` is set. `Path()` names a discovered route `{"kind":"uplink","uplink_node_id":"<id>"}`, with the id the rules left; the control plane does not check that it names an existing Node. The discovered routes live in the client alone: `SetUplinks` never receives them, so `uplink.Routes.Stored` never stores them.

### Dial Fallback

Route 0 dials through `fallbackDialer`, which keeps plexd reaching the control plane while the name it dials does not resolve on the Node. That is the control plane's name, or the proxy's with an [HTTP proxy](#http-proxy). That happens when the Node's [mesh DNS catch-all](../networking/mesh-dns.md#the-catch-all-as-default-route) sends every name to resolvers that do not answer: the pull that corrects the setting still arrives, and the setting is corrected from the control plane rather than on every Node by hand.

| Case | What the dialer does |
|------|----------------------|
| A dial succeeds, and the address's host is a name | Returns the connection and keeps its remote IP, an IPv4-mapped address unmapped, under the name. One address per name, in memory only; a later success replaces it |
| A dial succeeds, and the host is an IP literal | Returns the connection and keeps nothing |
| A dial fails with an error that holds a `*net.DNSError` (`errors.As`), the request's context is live, and an address is kept for the name | Dials the kept address once, with the port of the request, and returns that connection or that dial's error |
| A dial fails with a `*net.DNSError` for a name without a kept address | Returns the error unchanged, with no second dial |
| A dial fails with any other error, such as a refused connection | Returns the error unchanged, with no second dial |
| A dial fails after the request's context ended | Returns the error unchanged, with no second dial. A lookup that the context cuts short fails with a `*net.DNSError` too, although the name may resolve |

Each dial is a `net.Dialer` dial bounded by `ConnectTimeout`. TLS still verifies each certificate against a name and never against the dialed address: the control plane's against the host of the request URL, and an `https` proxy's against the host of `ProxyURL`. Every request of the client goes through the same transport, so the SSE stream, the session WebSocket and the upload of execution output fall back too. Nothing persists across a restart. A restart that resumes its identity dials the control plane for the first time after `plexd up` has set up mesh DNS, and by then nothing a killed run registered is left: on Linux the mesh interface's link holds no setting plexd made, on macOS the start removed plexd's keys from configd's dynamic store, and on Windows the start removed plexd's Name Resolution Policy Table rules and cleared the mesh adapter's search list (see [Stop, Crash and Opt-Out](../networking/mesh-dns.md#stop-crash-and-opt-out)), so the name resolves through the host's own servers then and the address is kept from the first dial.

| Level  | Message | Keys |
|--------|---------|------|
| `Warn` | `control plane name does not resolve, dialing its last address` | `host`, `address` (the kept address with the request's port, such as `203.0.113.10:443`), `error` (the original dial error). Logged on the first fallback of a name, before the fallback dial, and again only after the name resolved in between |
| `Info` | `control plane name resolves again` | `host`. The first ordinary dial of the name that succeeds after a logged fallback |

With an HTTP proxy, the lines are `proxy name does not resolve, dialing its last address` and `proxy name resolves again`. Their levels and keys are the same, and `host` is the proxy's.

The lines go to the logger passed to `NewControlPlane`, without a `component` key.

### Control Plane Key Pins

`PinnedKeys` narrows the client's trust in the control plane's certificate to the keys of its own chain, as the "Control plane key pins" section of plexsphere's agent contract (`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere) describes it. A pin is the SHA-256 of the DER-encoded SubjectPublicKeyInfo of one certificate's key, in padded standard base64, 44 characters: the encoding of an uplink `fingerprint`, and `ParseUplinkFingerprint` decodes both. It may name the key of the leaf, of an intermediate or of the root.

With pins, the client's TLS handshake with the control plane's own host and port sets `VerifyConnection` to `checkPins`, which runs once the chain verified as it does without pins, against the system roots or `TLSCAFile`. `checkPins` accepts the session when the SHA-256 of the `RawSubjectPublicKeyInfo` of a certificate in one of the `VerifiedChains` equals a pin, and fails the handshake with `ErrControlPlaneKeyNotPinned` otherwise, whose text is `api: no certificate in the control plane's verified chain has a pinned key`. It never reads `PeerCertificates`: a CA certificate is public, so a server can present a pinned one beside a chain of its own, and a match outside the verified chain proves nothing. Every route runs the control plane's handshake in this one function, on a direct connection as inside the CONNECT tunnel of a proxy or of an uplink Node, so the pins hold on every path, and a TLS-inspecting proxy, whose chain carries keys of its own CA, is refused from its first connection on. A handshake with any other host and port, such as the upload URL of an execution output, checks no pin. The one exception is the transport of [`DownloadRelease`](#downloadrelease): its dials carry a context mark (`withPinEveryHost`) that makes `handshake` check the pins on every host, so a plexd binary comes only from a host whose chain carries a pinned key.

`Validate` returns the first of these errors:

| Condition | Error |
|---|---|
| More than `MaxPinnedKeys` (8) entries | `api: config: pinned_keys holds <n> entries, at most 8` |
| An entry that does not decode, checked in order | `api: config: pinned_keys[<i>]: not 44 characters of padded standard base64 of 32 bytes` |
| An entry equal to an earlier one | `api: config: pinned_keys[<i>]: already pinned_keys[<j>]` |
| Pins with a `BaseURL` that is not `https` | `api: config: pinned_keys need an https base_url` |
| Pins with `TLSInsecureSkipVerify` | `api: config: pinned_keys and tls_insecure_skip_verify are mutually exclusive` |

`plexd up` and `plexd join` replace the configuration file's `pinned_keys` with the comma-separated entries of `PLEXD_API_PINNED_KEYS`, each trimmed of whitespace. An empty entry stays in the list, so `Validate` refuses it by its index, and a variable of whitespace alone leaves the file's list.

### Authentication

```go
bearer, err := identity.BearerToken()
// ...
client.SetAuthToken(bearer)
```

Thread-safe via `sync.RWMutex`. The token is injected as `Authorization: Bearer {token}` on every request. After registration the registrar arms the client with the NSK bearer envelope (`nsk_<env>_<base64url(node_id || nsk)>`, see the [registration reference](registration.md#bearertoken)) — never the raw NSK, which the control plane refuses with `401`.

The registrar is the sole owner of this credential: it arms the client on both of its paths (resumed identity and fresh registration), and no other production code calls `SetAuthToken`. One client is shared by every post-registration consumer — heartbeat, SSE, reconciler, key rotator, peer exchange, actions, node API, and the platform reporters — so a later assignment does not degrade one caller, it mutes all of them at once.

When the heartbeat parks on a credential the control plane keeps refusing, `plexd up` marks the client with `SetCredentialRefused(true)` through the heartbeat's credential-refused callback (see [Heartbeat Service](heartbeat-service.md#credential-park)), and `CredentialRefused()` reports the mark. While it is set, every request that would present the bearer fails with `ErrCredentialRefused` before any I/O: `newRequest` checks the mark first, and `ConnectSSE` and `OpenSessionConnection`, which build their own requests, check it too. Three calls pass: `POST /v1/register` carries no bearer, `UploadExecutionOutput` sends to a presigned URL without the bearer, and the heartbeat is the probe whose acceptance clears the mark again. `ErrCredentialRefused` is not an `*APIError`, so `errors.Is(err, ErrUnauthorized)` is false for it.

### API Methods

All methods accept a `context.Context` for cancellation and return typed responses.

| Method                | HTTP            | Path                                              | Request Type         | Response Type         |
|-----------------------|-----------------|---------------------------------------------------|----------------------|-----------------------|
| `Register`            | `POST`          | `/v1/register`                                    | `RegisterRequest`    | `*RegisterResponse`   |
| `Heartbeat`           | `POST`          | `/v1/nodes/{node_id}/heartbeat`                   | `HeartbeatRequest`   | `*HeartbeatResponse`  |
| `FetchState`          | `GET`           | `/v1/nodes/{node_id}/state`                       | —                    | `*NodeStateSnapshot`  |
| `ConnectSSE`          | `GET`           | `/v1/nodes/{node_id}/events`                      | —                    | `*http.Response`      |
| `RotateKeys`          | `POST`          | `/v1/keys/rotate`                                 | `KeyRotateRequest`   | `*KeyRotateResponse`  |
| `UpdateCapabilities`  | `PUT`           | `/v1/nodes/{node_id}/capabilities`                | `CapabilityManifestRequest`| —               |
| `ReportEndpoint`      | `PUT`           | `/v1/nodes/{node_id}/endpoint`                    | `EndpointRequest`    | `*EndpointResponse`   |
| `ReportEndpointCandidates` | `PUT`      | `/v1/nodes/{node_id}/endpoint-candidates`          | `EndpointCandidatesRequest` | `*EndpointCandidatesResponse` |
| `FetchSecret`         | `GET`           | `/v1/nodes/{node_id}/secrets/{name}` (optional `?version=N`) | —          | `*SecretEnvelope`     |
| `FetchHookVersion`    | `GET`           | `/v1/nodes/{node_id}/hooks/{name}/versions/{version}` | —           | `*NodeHookVersion`    |
| `FetchEdgePSK`        | `GET`           | `/v1/nodes/{node_id}/peers/{peer_node_id}/psk`     | —                    | `*EdgePSKEnvelope`    |
| `PutStateReport`      | `PUT`           | `/v1/nodes/{node_id}/state/reports/{key}`          | `NodeStateReportRequest` | `*NodeStateReportResponse` |
| `DeleteStateReport`   | `DELETE`        | `/v1/nodes/{node_id}/state/reports/{key}`          | —                    | — (`204 No Content`)  |
| `ExecutionCallback`   | `POST`          | `/v1/nodes/{node_id}/executions/{execution_id}`    | `ExecutionCallbackRequest` | `*ExecutionCallbackResponse` |
| `UploadExecutionOutput` | `PUT`         | presigned URL (no bearer token)                    | `[]byte`             | —                     |
| `DownloadRelease`     | `GET`           | a plexd download mirror URL (no bearer token)      | —                    | `io.ReadCloser`       |
| `ReportMetrics`       | `POST`          | `/v1/nodes/{node_id}/metrics`                     | `[]MetricSample` (JSON array) | `*IngestReceipt`   |
| `ReportLogs`          | `POST`          | `/v1/nodes/{node_id}/logs`                        | `[]LogLine` (NDJSON)  | `*IngestReceipt`      |
| `ReportAudit`         | `POST`          | `/v1/nodes/{node_id}/audit`                       | `[]AuditEvent` (NDJSON)| `*IngestReceipt`     |
| `ReportSessionActivity` | `POST`        | `/v1/nodes/{node_id}/sessions/{session_id}`        | `SessionActivityRequest` | — (`204 No Content`) |
| `OpenSessionConnection` | `GET` (WebSocket upgrade) | `/v1/nodes/{node_id}/sessions/{session_id}/connections/{connection_id}` | — | `net.Conn` (`101 Switching Protocols`) |
| `ReportIntegrityViolations` | `POST`    | `/v1/nodes/{node_id}/integrity-violations`         | `IntegrityViolationsRequest` | —            |
| `ReportHandshakes`    | `POST`          | `/v1/nodes/{node_id}/handshakes`                   | `HandshakeReportRequest` | `*HandshakeReportResponse` |
| `ReportRelayStatus`   | `PUT`           | `/v1/nodes/{node_id}/relay-status`                 | `RelayStatusRequest` | `*RelayStatusResponse` |
| `ReportIngressStatus` | `PUT`           | `/v1/nodes/{node_id}/ingress-status`               | `IngressStatusRequest` | `*IngressStatusResponse` |
| `ReportUserAccessStatus` | `PUT`        | `/v1/nodes/{node_id}/user-access-status`           | `UserAccessStatusRequest` | `*UserAccessStatusResponse` |
| `ReportSiteToSiteStatus` | `PUT`        | `/v1/nodes/{node_id}/site-to-site-status`          | `SiteToSiteStatusRequest` | `*SiteToSiteStatusResponse` |
| `ReportPolicyStatus`  | `PUT`           | `/v1/nodes/{node_id}/policy-status`                | `PolicyStatusRequest` | `*PolicyStatusResponse` |
| `ReportDesktopStatus` | `PUT`           | `/v1/nodes/{node_id}/desktop-status`               | `DesktopStatusRequest` | `*DesktopStatusResponse` |
| `ReportDesktopRelayStatus` | `PUT`      | `/v1/nodes/{node_id}/desktop-relay-status`         | `DesktopRelayStatusRequest` | `*DesktopRelayStatusResponse` |
| `FetchDesktopRelays`  | `GET`           | `/v1/nodes/{node_id}/sessions/{session_id}/desktop-relays` | none        | `*DesktopRelayOfferResponse` |
| `ReportUplinkStatus`  | `PUT`           | `/v1/nodes/{node_id}/uplink-status`                | `UplinkStatusRequest` | `*UplinkStatusResponse` |
| `FetchUplinkAccessKey` | `GET`          | `/v1/nodes/{node_id}/uplinks/{uplink_node_id}/access-keys/{key_id}` | — | `*UplinkAccessKeyEnvelope` |
| `ReportAgentSettingsStatus` | `PUT`     | `/v1/nodes/{node_id}/agent-settings-status`        | `AgentSettingsStatusRequest` | `*AgentSettingsStatusResponse` |
| `FetchProxyPassword`  | `GET`           | `/v1/nodes/{node_id}/proxy-passwords/{password_id}` | none                | `[]byte`              |
| `ReportTimeServerStatus` | `PUT`        | `/v1/nodes/{node_id}/time-server-status`           | `TimeServerStatusRequest` | `*TimeServerStatusResponse` |

`FetchEdgePSK` takes the node ID and the peer's node ID, path-escapes both, and returns the envelope only when the body is exactly `EdgePSKEnvelopeSize` (60) bytes and both the `X-Plexsphere-PSK-KID` and `X-Plexsphere-PSK-Epoch` headers are present. The body is key material, so no error it returns quotes it. See [API Types](api-types.md#edge-psk) for the envelope.

`ReportEndpointCandidates` path-escapes the node ID and sends a nil `Candidates` as `[]`, on a copy, because the contract refuses `null`. A report with more than `MaxEndpointCandidates` (8) entries returns `api: report endpoint candidates: <n> candidates:` wrapping `ErrEndpointCandidatesTooMany`, without a request. See [API Types](api-types.md#endpoint-candidates).

`ReportRelayStatus` path-escapes the node ID and sends the request as passed. It validates nothing: the [relay status reporter](../bridge/nat-relay.md#relay-status-report) builds only the four shapes the contract admits, and the control plane refuses any other with `400 invalid_relay_status` or `400 malformed_relay_status`. See [API Types](api-types.md#relay-status).

`ReportIngressStatus` path-escapes the node ID and sends the request as passed. It validates nothing: the [ingress status reporter](../bridge/public-ingress.md#ingress-status-report) sends only the two states the contract admits, `IngressStateEnabled` and `IngressStateOptedOut`, and builds only the rule entries it admits, skipping a rule whose `id` is no canonical UUID or repeats an earlier one. The control plane refuses any other shape with `400 malformed_ingress_status` or `400 invalid_ingress_status`. An error returns unchanged with a nil response. See [API Types](api-types.md#ingress-status).

`ReportUserAccessStatus` path-escapes the node ID and sends the request as passed. It validates nothing: the [user access status reporter](../bridge/user-access-integration.md#user-access-status-report) sends only the two states the contract admits, `UserAccessStateEnabled` and `UserAccessStateOptedOut`, and builds only the provider entries it admits, leaving out a provider whose `id` is no canonical UUID or repeats an earlier one. The control plane refuses any other shape with `400 malformed_user_access_status` or `400 invalid_user_access_status`. An error returns unchanged with a nil response. See [API Types](api-types.md#user-access-status).

`ReportSiteToSiteStatus` path-escapes the node ID and sends the request as passed. It validates nothing: the site-to-site status reporter (see [Site-to-Site VPN](../bridge/site-to-site-vpn.md)) sends only the two states the contract admits, `SiteToSiteStateEnabled` and `SiteToSiteStateOptedOut`, and builds only the tunnel entries it admits, leaving out a tunnel whose `id` is no canonical UUID or repeats an earlier one. The control plane refuses any other shape with `400 malformed_site_to_site_status` or `400 invalid_site_to_site_status`. An error returns unchanged with a nil response. See [API Types](api-types.md#site-to-site-status).

`ReportPolicyStatus` path-escapes the node ID and replaces a nil `Revisions` in `Applied` and in `Rejected` with `[]`, on a copy, because the contract refuses `null` with `400 invalid_policy_status`; the caller's request is left as passed. It validates nothing else: the [policy status reporter](../networking/network-policy.md#policy-status-report) builds only the shapes the contract admits, and the control plane refuses any other with `400 invalid_policy_status` or `400 malformed_policy_status`. See [API Types](api-types.md#policy-status).

`ReportDesktopStatus` path-escapes the node ID and sends the request as passed. It validates nothing: the desktop status reporter sends only two reports, `DesktopStateEnabled` with the two modes `DesktopModeCurrentScreen` and `DesktopModeNewDesktop`, and `DesktopStateOptedOut` without modes, and the control plane refuses a report that breaks the contract's rules with `400 malformed_desktop_status_request` or `400 invalid_desktop_status`. An error returns unchanged with a nil response. It has no retry of its own: the reporter sends again after a `5xx` answer or a transport error (see [API Endpoints](api-endpoints.md#desktop-status)). See [API Types](api-types.md#desktop-status).

`ReportDesktopRelayStatus` path-escapes the node ID and sends the request as passed. It validates nothing: the [desktop relay status reporter](../bridge/desktop-relay.md#desktop-relay-status-report) builds only the shapes the contract admits, and the control plane refuses any other with `400 malformed_desktop_relay_status_request` or `invalid_desktop_relay_status`.

`FetchDesktopRelays(ctx, nodeID, sessionID)` path-escapes both ids and sends no body. It returns a `nil` `Relays`, from a `null` or absent member, as an empty slice, so a caller reads it as an offer without an entry rather than as no offer. Every answer but `200` is returned as the error. `errors.Is(err, ErrServer)` holds for a `501` as for a `500`, so a caller that retries a server error has to leave the `501` out by its status, as the [desktop session](../desktop/desktop-sessions.md) does. The credential is a bearer secret until the session's expiry, so neither the call nor the client logs the response body; a caller logs the response or one entry, never the bare `Relays` slice, which slog's JSON handler marshals whole.

`ReportUplinkStatus` path-escapes the node ID and sends the request as passed. It validates nothing: the [uplink status reporter](../networking/uplink-node.md#the-status-report) builds only the four shapes the contract admits, and the control plane refuses any other with `400 invalid_uplink_status` or `400 malformed_uplink_status`. See [API Types](api-types.md#uplink-status).

`FetchUplinkAccessKey(ctx, nodeID, uplinkNodeID, keyID)` path-escapes the three ids and returns the envelope only when the body holds `MinUplinkAccessKeyEnvelopeSize` (60) to `MaxUplinkAccessKeyEnvelopeSize` (284) bytes and the `X-Plexsphere-Uplink-Access-Key-Name` header is present; otherwise its error wraps `ErrUplinkAccessKeyEnvelope`. The body is key material, so no error it returns quotes it. See [API Types](api-types.md#uplink-access-key).

`ReportAgentSettingsStatus` path-escapes the node ID and sends a nil `Settings` as `[]`, on a copy, because the contract's report always carries the member; the caller's request is left as passed. It validates nothing else: the [agent settings reporter](agent-settings.md#the-report) sends only the reports the manager builds within the contract's rules, and the control plane refuses any other with `400 malformed_agent_settings_status` or `400 invalid_agent_settings_status`. An error returns unchanged with a nil response. See [API Types](api-types.md#agent-settings-status).

`FetchProxyPassword(ctx, nodeID, passwordID)` path-escapes both ids and returns the body only when it holds `MinProxyPasswordEnvelopeSize` (29) to `MaxProxyPasswordEnvelopeSize` (284) bytes; otherwise its error wraps `ErrProxyPasswordEnvelope`. A non-2xx answer returns the `*APIError` its problem body describes. The body is key material, so no error it returns quotes it. The [agent settings manager](agent-settings.md#applying) calls it under a budget of 20 s and opens the envelope itself. See [API Types](api-types.md#proxy-password).

`ReportTimeServerStatus` path-escapes the node ID and sends the request as passed. It validates nothing: the [time server status reporter](../networking/time-server.md#the-status-report) sends only the five states the contract admits, and the control plane refuses any other with `400 malformed_time_server_status`. An error returns unchanged with a nil response. See [API Types](api-types.md#time-server-status).

### DownloadRelease {#downloadrelease}

```go
func (c *ControlPlane) DownloadRelease(ctx context.Context, rawURL string) (io.ReadCloser, error)
```

`DownloadRelease` downloads an asset of the plexd download mirror that the state pull's `plexd_release` block names, for [`service.upgrade`](../actions/remote-actions-hooks.md#upgrade-from-the-mirror). It reaches the mirror on the path the client reaches the control plane on: directly, through the proxy, or through an uplink Node, which forwards to the mirror as one of the destinations its pull lists.

1. Before any dial it checks the URL. One that does not parse as an absolute `http` or `https` URL with a host fails with `api: release download url: <reason>`, and one whose scheme is weaker than `api.base_url`'s, `http` under an `https` control plane, with `api: release download url scheme "http" is weaker than the control plane's`.
2. It builds a transport of its own from a clone of the client's, so a download never reuses a connection another request opened, such as an unpinned upload's. With an `https` base URL the clone's `DialTLSContext` is `dialControlPlane` under the pin mark, so the control plane's CA and its key pins apply to the mirror's host.
3. It sends a `GET` without an `Authorization` header: the mirror needs none, and the node's credential must not reach a host a pull named. The client follows no redirect and has no `Timeout`: `ctx`, the action's run deadline in plexd, bounds the download, which can outlast `api.request_timeout`.
4. A transport error, a failed dial or handshake included, returns `api: download release: <error>`. Every status but `200` returns the `*APIError` of the answer, such as `api: HTTP 502 (plexd_download_upstream_unavailable): <detail>` from a mirror that cannot fetch the release yet, or a `404` for a platform it does not serve.
5. It returns the body. The caller closes it, and its `Close` also closes the clone's idle connections.

### Signed Pull

`SetPullVerification(pv PullVerification)` makes `FetchState` check every state pull as the "Signed pull" section of plexsphere's agent contract (`docs/reference/api/plexd-agent-contract.md` in plexsphere/plexsphere) describes it. Without a call, or with a nil `Verifier`, `FetchState` sends no nonce and checks nothing. It is safe for concurrent use. `plexd up` calls it right after it builds the verifier and before its first pull, with the identity's `pull_signature_required` as `Required` and an `OnRequired` that calls [`registration.CommitPullSignatureRequired`](registration.md#commitpullsignaturerequired).

```go
type PullVerification struct {
    Verifier   *Ed25519Verifier // the key the node trusts; nil verifies nothing
    Required   bool             // refuse every pull without a valid signature
    OnRequired func() error     // persists the requirement; nil persists nothing
}
```

Under `SetPullVerification`, `FetchState` draws 16 random bytes for every pull and sends them in the `Plexsphere-Pull-Nonce` header (`PullNonceHeader`) as base64url without padding, 22 characters. It reads the whole body, with a gzip `Content-Encoding` undone, decodes it as it does without verification, and then checks the `Plexsphere-Pull-Signature` header (`PullSignatureHeader`) against the node ID it was called with, the nonce it sent, the body bytes and the body's `signing_key`. The checks run in this order, and the first that fails refuses the pull:

| # | Check | Reason |
|---|---|---|
| 1 | The header is not given twice. Checked while the signature is not required as well | `Plexsphere-Pull-Signature header given twice` |
| 2 | The header is present with a value. While the signature is not required, a pull without one passes here unchecked | `no Plexsphere-Pull-Signature header` |
| 3 | The value decodes from standard base64 | `Plexsphere-Pull-Signature is not standard base64` |
| 4 | It decodes to one JSON object with exactly the seven envelope members: `id`, `type`, `scope`, `key_id`, `issued_at`, `payload` and `signature` | `signature envelope does not have exactly the seven envelope members` |
| 5 | `ParseEnvelope` accepts it | `signature envelope: <cause>`, where `<cause>` is the `ParseEnvelope` error |
| 6 | `type` is `node_state` (`EventTypeNodeState`) | `signature envelope type "<type>" is not node_state` |
| 7 | The body carries a `signing_key` | `signed pull carries no signing_key` |
| 8 | `signing_key.key_changes` lead from the key the verifier holds to `signing_key` (see [Key changes](event-verification.md#key-changes)) | The walk's error, such as `no key change path from <held key_id> to <key_id>` |
| 9 | `key_id` equals `signing_key.key_id` | `signature envelope key_id "<id>" is not signing_key.key_id "<key_id>"` |
| 10 | The signature verifies under the key the walk reached, over `SignedMessage` | `signature does not verify under <key_id>` |
| 11 | `payload.node_id` is the node ID, compared without regard to case | `node_id "<node_id>" is not this node` |
| 12 | `payload.nonce` is the nonce sent | `nonce differs from the one sent` |
| 13 | `payload.body_sha256` is the standard base64 of the SHA-256 of the body bytes read | `body_sha256 differs from the body received` |

A refused pull returns no snapshot and an error that wraps `ErrPullRefused` and reads `api: state pull refused: <reason>`. The payload is decoded as a `NodeStatePullPayload`, and one that is no such object leaves every member empty, which check 11 refuses. `issued_at` and `scope` are compared to nothing: the nonce makes each signature good for one pull. The walk never changes the verifier; the [signing-key dispatch handler](reconciliation.md#dispatchhandler) installs the pull's key once the pull is applied.

The other errors of a pull under verification are not refusals. A transport error, `ErrCredentialRefused` and an `*APIError` return as without verification. A gzip body that does not open returns `api: gzip decompress response: <cause>`, a body whose read fails `api: state pull: read body: <cause>`, and a body of more than 10485760 bytes, counted after a gzip encoding is undone, `api: state pull: body exceeds 10485760 bytes`, so a body is never hashed short. A body that does not decode returns `api: decode response: <cause>`, an empty `200` body `api: decode response: EOF`. Each of these comes before the signature checks. A `204` has no body: its snapshot is empty, and without the header it passes only while the signature is not required.

The requirement starts as `Required`. While it is off, a pull without the header passes, so a node that registered with a control plane that does not sign keeps converging, and the dispatch handler installs that pull's `signing_key` as it always did. The first pull that passes every check while it is off turns the requirement on for the rest of the run and logs `state pulls must be signed from now on` at Info with `component=api`; from then on a pull without the header is refused. `FetchState` calls `OnRequired` after that pull, and after each later verified pull until `OnRequired` returns nil, one call at a time. A failure logs `pull signature requirement not persisted; retrying on the next signed pull` at Warn with `component=api` and `error`, and does not refuse the pull. A `Required` of true counts as persisted, so `OnRequired` is never called then, and a nil `OnRequired` counts as done.

The check sits in `FetchState`, so the reconciler and the SSE manager's poll refuse alike, and a refused pull reaches no dispatch handler, no reconcile handler and no cycle observer (see [Reconciliation Cycle](reconciliation.md#reconciliation-cycle)). See [`GET /v1/nodes/{node_id}/state`](api-endpoints.md#signed-pull) for the wire format.

### DialTunnel

```go
func (c *ControlPlane) DialTunnel(ctx context.Context, address string) (net.Conn, error)
```

`DialTunnel` returns a byte stream to `address`, a `host:port`, on route 0, the node's first-ranked path: through the proxy in force when one is set, the configured one or the one `SetProxy` took, and directly otherwise, never through another uplink Node, whatever path the client's own requests take. The [uplink listener](../networking/uplink-node.md) forwards its tunnels with it, so a tunnel never chains through a second uplink Node. It never runs a [discovery](#discovery) and never dials a discovered route. It loads route 0 once per call, so a `SetProxy` while it dials does not mix the old proxy with the new; a tunnel that is open when route 0 changes stays open.

- **Without a proxy** it dials `address` with the client's dialer, so a tunnel to the control plane's name falls back to its last address as the client's own connections do (see [Dial Fallback](#dial-fallback)).
- **With a proxy** it dials the proxy through the same dial route 0 uses, completes the TLS handshake with an `https` proxy as route 0 does, and sends `CONNECT address` with the `Host` header and the proxy URL's credentials as `Proxy-Authorization: Basic`. The password is the one route 0 sends: the one from `ProxyPasswordFile`, or the password of a delivered proxy. A refused CONNECT returns a [`*ProxyConnectError`](#error-types), and there is no fallback to a direct connection. Errors name the proxy by `host:port` alone, never with its credentials.

The dial and the CONNECT exchange run under `ConnectTimeout` or the earlier deadline of `ctx`, and a canceled `ctx` ends them with `context.Canceled`. The returned connection carries no deadline. It reads the bytes the proxy sent behind its `200` first, and its `CloseWrite` half-closes the connection beneath, so a half-close passes through the tunnel.

`OpenSessionConnection(ctx, nodeID, sessionID, connectionID)` opens the connection a `session_connect` event asked for (see [Event Type Constants](#event-type-constants)), which carries the SSH transport of an ssh session or the negotiation of a desktop session. It checks the refused-credential mark first, and an empty node, session or connection id returns `api: open session connection: node_id, session_id and connection_id are required`, both before any I/O. It path-escapes the three ids and dials a WebSocket with `github.com/coder/websocket` through a copy of the shared HTTP client without its `Timeout`, so the connection reaches the control plane over the same TLS settings, connect timeout and base URL as every other call, and carries `Authorization: Bearer {token}` and `User-Agent: plexd/{version}`. The shared transport sets its own `TLSClientConfig` without `ForceAttemptHTTP2`, so it speaks HTTP/1.1, which the upgrade needs. `ctx` bounds the handshake only: the connection lives until `Close`. Once the upgrade succeeded, the connection that carried it is kept off the guard of [Connections on an earlier path](#paths-to-the-control-plane), so a later path change does not cut the session. A refused upgrade returns `api: open session connection:` wrapping an `*APIError` with the status and the problem `code`, such as `404 session_connection_not_found` or `409 session_not_active`; any other failure wraps its cause under the same prefix. The returned `net.Conn` reads and writes the payload of binary messages only: pings are answered inside `Read`, a close with status `1000` or `1001` reads as `io.EOF`, and a text message closes the connection with `1003` and fails the read. `Close` starts the close handshake (status `1000`) on its own goroutine, once, and returns nil at once: the handshake waits up to 5 s for each close frame, and an ssh session closes its connections under a 2 s drain bound. Pending reads and writes are cancelled first, so a blocked `Read` still returns promptly; cancelling a `Read` in flight closes the socket, so the `1000` frame may not reach the control plane. See [API Endpoints](api-endpoints.md#get-v1-nodes-node-id-sessions-session-id-connections-connection-id).

### Generic Helpers

```go
func (c *ControlPlane) PostJSON(ctx context.Context, path string, body any, result any) error
func (c *ControlPlane) GetJSON(ctx context.Context, path string, result any) error
```

## Error Types

HTTP errors the control plane answers are mapped to structured `*APIError` values supporting `errors.Is` and `errors.As`. A refusal by the [HTTP proxy](#http-proxy) is a `*ProxyConnectError` instead, and a failed dial to an uplink Node an `*UplinkError`, both described below.

| Sentinel           | Status | Description                          |
|--------------------|--------|--------------------------------------|
| `ErrBadRequest`    | 400    | Invalid request                      |
| `ErrUnauthorized`  | 401    | Authentication failure               |
| `ErrForbidden`     | 403    | Access denied (permanent)            |
| `ErrNotFound`      | 404    | Resource not found (permanent)       |
| `ErrConflict`      | 409    | Conflict                             |
| `ErrPayloadTooLarge`| 413   | Request body too large               |
| `ErrRateLimit`     | 429    | Rate limited (has `RetryAfter`)      |
| `ErrServer`        | 5xx    | Server error (matches any 5xx)       |

```go
resp, err := client.FetchState(ctx, nodeID)
if errors.Is(err, api.ErrUnauthorized) {
    // the credential was refused; only the heartbeat decides whether to
    // park (see Authentication)
} else if errors.Is(err, api.ErrCredentialRefused) {
    // no request was sent; retry on the next cycle
} else if errors.Is(err, api.ErrRateLimit) {
    var apiErr *api.APIError
    errors.As(err, &apiErr)
    time.Sleep(apiErr.RetryAfter)
}
```

An HTTP proxy that refuses a tunnel gives an error type of its own:

```go
type ProxyConnectError struct {
    Proxy      string // the proxy URL's host, with its port when the URL names one
    Target     string // host:port the tunnel was asked for
    StatusCode int
}
```

`ProxyConnectError` reports that the [HTTP proxy](#http-proxy) answered a CONNECT with a status other than `200`. `errors.As` finds it in the error of every call. It is not an `*APIError`, because the control plane never saw the request: `errors.Is(err, api.ErrForbidden)` is false for a proxy's `403`, and none of the functions below classifies it. Its text is `api: proxy <Proxy> refused CONNECT to <Target>: <StatusCode> <status text>`. The status text comes from the code, and nothing else the proxy sent is in the error. A proxy that cannot be reached and a failed TLS handshake with an `https` proxy return a `*net.OpError` whose `Op` is `proxyconnect`, the shape `net/http` gave them, unless the request ends first: it then fails with its timeout. A failure to send the CONNECT or to read its answer reads `api: proxy <host:port>: send CONNECT: …` or `api: proxy <host:port>: read CONNECT response: …`. A control plane certificate that fails verification inside the tunnel carries no such `*net.OpError`.

A failed dial to an [uplink Node](#paths-to-the-control-plane) gives one more type, one per address:

```go
type UplinkError struct {
    NodeID, Address, Target string // the uplink Node, the host:port dialed, the CONNECT target
    StatusCode int                  // set when the listener refused the CONNECT
    Err        error                // the cause of any other failure
}
```

Its text is `api: uplink Node <NodeID> at <Address> refused CONNECT to <Target>: <StatusCode> <status text>` for a refusal, such as `407 Proxy Authentication Required` for a key the listener does not take, and `api: uplink Node <NodeID> at <Address>: <Err>` otherwise. A listener whose key does not match the pin gives `Err` = `ErrUplinkPinMismatch`, whose text is `the listener's key does not match the pinned fingerprint`. No access key's name or secret reaches the error. `UplinkError` is not an `*APIError` either. When every route of a walk fails, the error joins the routes' errors, so `errors.As` finds a `*ProxyConnectError` or an `*UplinkError` in it.

Two more sentinels are no `*APIError`, because the client refuses what the control plane, or whatever answered in its place, sent. `ErrControlPlaneKeyNotPinned` fails a TLS handshake with the control plane when the client holds pins and no certificate of a chain it verified carries a pinned key (see [Control Plane Key Pins](#control-plane-key-pins)); `errors.Is` finds it in the error of the call whose dial failed. `ErrPullRefused` is wrapped by the error of a `FetchState` whose pull failed a signature check (see [Signed Pull](#signed-pull)).

`IsSessionRevokedOrExpired(err error) bool` classifies the answers to `ReportSessionActivity`. It extracts the `*APIError` with `errors.As`, so a wrapped error is classified too, and reports true for a `409` carrying `session_already_revoked` or `session_expired`. Everything else is false, including a `400` `malformed_session_activity`, which is a verdict on the row rather than on the session; a `501` `access_session_not_provisioned`, which faults the callback endpoint rather than the session, and that endpoint may be provisioned mid-session; and a `404` `session_not_found`, which is not a terminal state but the `sessions` block and the session store disagreeing — two separate reads, so a lagging replica or a record written after the block was rendered produces it, and the entry standing in the block is the control plane still asking for the session. All three stay retryable, except a `400` to a tcp `session_active` row: its bytes never change, so the session warns once and does not re-send it (see [Activity Reports](../networking/secure-access-tunneling.md#activity-reports)). A true answer is the control plane's verdict that the session has reached a terminal state, and the node reads it as the drain signal: the entry leaves the `sessions` block on a following pull and the block drain, or a verified `session_revoked` event naming the session, performs the teardown. The answer itself never closes a session.

`IsHandshakeReportNotServed(err error) bool` classifies the answers to `ReportHandshakes`. It is true for an `*APIError` with status `404`, whatever its code, and for a `501` carrying `handshakes_not_provisioned`: both mean the control plane does not serve the operation yet. Everything else is false, including a `501` with another code. The [handshake reporter](heartbeat-service.md#handshake-reporter) logs a true answer once at Info and keeps reporting every interval.

`IsEdgePSKNotServed(err error) bool` classifies the answers to `FetchEdgePSK`. It is true for an `*APIError` with status `404` and any code but `peer_not_found`, and for a `501` carrying `psk_delivery_not_provisioned`: a control plane older than the operation has no route for it, and its router answers `404` with whatever code its not-found handler writes. A `404` `peer_not_found` is the operation's own answer while the peer has not landed in the Domain yet, so it is false, and the [edge PSK store](../networking/wireguard.md#edge-psks) retries it on the next pull. The store logs a true answer once at Info and sends at most one request per pull until the control plane serves edge PSKs.

`IsEndpointCandidatesNotServed(err error) bool` classifies the answers to `ReportEndpointCandidates`. It is true for an `*APIError` with status `404` and any code but `endpoint_peer_not_found`, and for a `501` carrying `endpoint_candidates_not_provisioned`: a control plane older than the operation has no route for it, and its router answers `404` with whatever its not-found handler writes. A `404` `endpoint_peer_not_found` is the operation's own answer when the node reports before the control plane has registered it as a peer, which a later cycle heals, so it is false. The [candidate publisher](../networking/nat-traversal.md#local-endpoint-candidates) logs a true answer once at Info and keeps reporting every cycle.

`IsRelayStatusNotServed(err error) bool` classifies the answers to `ReportRelayStatus`. It is true for an `*APIError` with status `404` and any code but `relay_status_node_gone`, and for a `501` carrying `relay_status_not_provisioned`: a control plane older than the operation has no route for it, and its router answers `404` with whatever its not-found handler writes, so no code can be required of it. A `404` `relay_status_node_gone` is the operation's own answer when the node was removed while the request ran, a verdict on the node rather than a missing route, so it is false. Everything else is false, a nil error included. The [relay status reporter](../bridge/nat-relay.md#relay-status-report) logs a true answer once at Info, keeps reporting every interval, and sends no `stopped` at shutdown while the control plane does not serve the report.

`IsIngressStatusNotServed(err error) bool` classifies the answers to `ReportIngressStatus`. It is true for an `*APIError` with status `404` and any code but `ingress_status_node_gone`, and for a `501` carrying `ingress_status_not_provisioned`: a control plane older than the operation has no route for it, and its router answers `404` with whatever its not-found handler writes, so no code can be required of it. A `404` `ingress_status_node_gone` is the operation's own answer when the node was removed while the request ran, a verdict on the node rather than a missing surface, so it is false. Everything else is false, a nil error, an error that is not an `*APIError` and a `501` with another code included. The [ingress status reporter](../bridge/public-ingress.md#ingress-status-report) logs a true answer once at Info, keeps reporting every interval, and keeps serving as the pull says.

`IsUserAccessStatusNotServed(err error) bool` classifies the answers to `ReportUserAccessStatus` the same way. It is true for an `*APIError` with status `404` and any code but `user_access_status_node_gone`, and for a `501` carrying `user_access_status_not_provisioned`. A `404` `user_access_status_node_gone` is the operation's own answer when the node was removed while the request ran, so it is false. Everything else is false, a nil error, an error that is not an `*APIError` and a `501` with another code included. The [user access status reporter](../bridge/user-access-integration.md#user-access-status-report) logs a true answer once at Info, keeps reporting every interval, and keeps serving as the pull says.

`IsSiteToSiteStatusNotServed(err error) bool` classifies the answers to `ReportSiteToSiteStatus` the same way. It is true for an `*APIError` with status `404` and any code but `site_to_site_status_node_gone`, and for a `501` carrying `site_to_site_status_not_provisioned`. A `404` `site_to_site_status_node_gone` is the operation's own answer when the node was removed while the request ran, so it is false. Everything else is false, a nil error, an error that is not an `*APIError` and a `501` with another code included. The site-to-site status reporter logs a true answer once at Info, keeps reporting every interval, and keeps serving as the pull says.

`IsUplinkStatusNotServed(err error) bool` classifies the answers to `ReportUplinkStatus` the same way. It is true for an `*APIError` with status `404` and any code but `uplink_status_node_gone`, and for a `501` carrying `uplink_status_not_provisioned`. Everything else is false, a nil error, an error that is not an `*APIError` and a `501` with another code included. The [uplink status reporter](../networking/uplink-node.md#the-status-report) logs a true answer once at Info, keeps reporting every interval, and keeps serving as the pull says.

`IsUplinkAccessKeyNotServed(err error) bool` classifies the answers to `FetchUplinkAccessKey`. It is true for an `*APIError` with status `404` and any code but `uplink_access_key_not_found`, and for a `501` carrying `uplink_access_key_not_provisioned`. A `404` `uplink_access_key_not_found` is the operation's own answer that the key is not there for this node, so it is false. The [access keys](../networking/uplink-node.md#access-keys) log a true answer once at Info, end the fetches of that pull, and try again with the next pull.

`IsAgentSettingsStatusNotServed(err error) bool` classifies the answers to `ReportAgentSettingsStatus` the same way. It is true for an `*APIError` with status `404` and any code but `agent_settings_status_node_gone`, and for a `501` carrying `agent_settings_status_not_provisioned`. A `404` `agent_settings_status_node_gone` is the operation's own answer when the node was removed while the report ran, a verdict on the node rather than a missing surface, so it is false. Everything else is false, a nil error, an error that is not an `*APIError` and a `501` with another code included. The [agent settings reporter](agent-settings.md#the-report) logs a true answer once at Info and sends again only when the manager notifies it, after the next pull, never on its 30 s retry timer.

`IsProxyPasswordNotServed(err error) bool` classifies the answers to `FetchProxyPassword`. It is true for an `*APIError` with status `404` and any code but `proxy_password_not_found`, and for a `501` carrying `proxy_password_not_provisioned`. A `404` `proxy_password_not_found` is the operation's own answer that the password is not there for this node, so it is false. On a true answer the [agent settings manager](agent-settings.md#applying) reports the delivered proxy as `failed` with `control plane does not serve proxy passwords`, keeps the proxy in force, and fetches again at the next pull.

`IsPolicyStatusNotServed(err error) bool` classifies the answers to `ReportPolicyStatus`. It is true for an `*APIError` with status `404` and any code but `policy_status_node_gone`: a control plane older than the operation has no route for it, and its router answers `404` with whatever its not-found handler writes, so no code can be required of it. A `404` `policy_status_node_gone` is the operation's own answer when the node was removed while the report was in flight, so it is false. Everything else is false, a nil error and an error that is not an `*APIError` included. The contract asks the agent to stop reporting until it restarts on a true answer, and the [policy status reporter](../networking/network-policy.md#policy-status-report) does: it logs the answer once at Info and sends nothing more.

`IsPolicyStatusNotProvisioned(err error) bool` is true for an `*APIError` with status `501` and the code `policy_status_not_provisioned`: the control plane serves the operation, but its recording service is not wired, so a later report may be accepted. Everything else is false, a nil error, an error that is not an `*APIError` and a `501` with another code included. The policy status reporter logs a true answer once at Info and sends again every interval. The two answers have classifiers of their own, unlike the two of `IsRelayStatusNotServed`, because the reporter stops on the first and must not stop on the second.

`IsDesktopStatusNotServed(err error) bool` classifies the answers to `ReportDesktopStatus`. It is true for an `*APIError` with status `404` and any code but `desktop_status_node_gone`: a control plane older than the operation has no route for it, and its router answers `404` with whatever its not-found handler writes, so no code can be required of it. A `404` `desktop_status_node_gone` is the operation's own answer when the node was removed while the report was in flight, so it is false. Everything else is false, a nil error, an error that is not an `*APIError` and a `501` `desktop_status_not_provisioned` included: the contract has the agent send the report again after a `501`, so it is a server error like any other and has no classifier. The desktop status reporter logs a true answer once at Info. It stops on every `4xx`, a true answer or not, and sends nothing more until plexd starts again.

`IsDesktopRelayStatusNotServed(err error) bool` classifies the answers to `ReportDesktopRelayStatus`. It is true for an `*APIError` with status `404` and any code but `desktop_relay_status_node_gone`: a control plane older than the operation has no route for it, and its router answers `404` with whatever its not-found handler writes. The operation's own `404` is `desktop_relay_status_node_gone`: the node was removed while the report was in flight. A `501` `desktop_relay_status_not_provisioned` is false: the deployment serves the route without wiring it, and the reporter keeps its cadence after it as after any other failure.

`IsTimeServerStatusNotServed(err error) bool` classifies the answers to `ReportTimeServerStatus` the same way. It is true for an `*APIError` with status `404` and any code but `time_server_status_node_gone`. A `404` `time_server_status_node_gone` is the operation's own answer when the node was removed while the report was in flight, so it is false. Everything else is false, a nil error, an error that is not an `*APIError` and a `501` `time_server_status_not_provisioned` included. The [time server status reporter](../networking/time-server.md#the-status-report) logs a true answer once at Info, keeps reporting every interval, and keeps serving.

`IsHookMetadataRefused(err error) bool` classifies the answers to `UpdateCapabilities`. It is true for an `*APIError` with status `413`, whatever its code, and for a `400` carrying `malformed_capabilities_request`, `declared_hook_invalid`, `declared_hooks_too_many`, `hook_rollout_errors_too_many`, or `hook_rollout_error_invalid`. A control plane that predates the hook metadata refuses its keys with the first code, and the other four mean plexd's copy of the limits has drifted from the control plane's. The metadata includes a rolled-out hook's `source` and `version` and the `hook_rollout_errors` list. A `413` needs no code because any layer on the path can say the manifest is over budget, and a proxy's own `413` carries none. Everything else is false, a nil error included, and so is a `400` with another code or none, such as `binary_checksum_invalid`, which the short entry would draw again. On a true answer for a manifest that carries metadata, the [capability reporter](../actions/remote-actions-hooks.md#when-hook-metadata-is-refused) sends the short form at once, with no backoff, and tries the wide form again when the built content changes and about hourly.

`IsTokenRateLimited(err error) bool` classifies the answers to `Register`. It is true for an `*APIError` with status `429` carrying `token_rate_limited`: the rate limit of the bootstrap token's BootstrapToken policy refused the registration. The token is valid, the refusal did not count as a redemption, and the same request succeeds once its `Retry-After` has passed. Everything else is false, a nil error included, and so is a `429` with another code or none, such as the per-IP limiter's `rate_limited`, which refuses the caller's address before any token is looked up. On a true answer the [registrar](registration.md#rate-limited-bootstrap-token) waits the hint without counting it against `max_retry_duration`. `ClassifyError` still reads every `429` as `RespectServer`.

`APIError.CorrelationID` carries the `correlation_id` member of the control plane's problem document; when the document has no id, the client falls back to the `X-Correlation-Id` header of that same response. Both sources are read only from an `application/problem+json` response, so an id minted by a proxy or gateway that answered in place of the control plane is not presented as a control-plane id. The header itself is not authenticated, so that gate is the whole guarantee: a tracing proxy that passes the control plane's problem document through untouched and stamps its own `X-Correlation-Id` on it is indistinguishable, and a fallback id may be that proxy's request id rather than one the control-plane log keys. The field also stays empty for an id longer than 256 bytes, which is dropped rather than truncated because a truncated id keys nothing, and any unprintable rune is stripped — from the message the error string renders alongside the id as well — so a hostile intermediary cannot forge a log line or emit a terminal escape through the error string. `APIError.Code`, the third response-derived field the error string renders, is guarded by rejection rather than stripping: a code longer than 128 bytes or carrying any unprintable rune is dropped whole, because stripping a rune out of it could collapse a forged code onto a live one the classifiers branch on. A set id is appended to the error string as a trailing ` (correlation_id=...)` segment, so every logged failure line carries it. The id keys the control-plane log, so an operator can quote it there.

## SSEManager

`SSEManager` is the top-level orchestrator that wires together SSE streaming, reconnection, verification, and event dispatching.

### Lifecycle

```go
logger := slog.Default()
mgr := api.NewSSEManager(client, nil, logger) // nil verifier = NoOpVerifier

// Register handlers before Start
mgr.RegisterHandler("node_state_updated", func(ctx context.Context, env api.Envelope) error {
    // request a reconcile — the state pull is authoritative
    return nil
})
mgr.RegisterHandler("policy_updated", func(ctx context.Context, env api.Envelope) error {
    // handle policy change
    return nil
})

// Start blocks until context cancelled, Shutdown called, or permanent error
ctx, cancel := context.WithCancel(context.Background())
go func() {
    if err := mgr.Start(ctx, nodeID); err != nil {
        log.Printf("SSE manager stopped: %v", err)
    }
}()

// Later: graceful shutdown
mgr.Shutdown()
```

### Methods

| Method                 | Description                                                    |
|------------------------|----------------------------------------------------------------|
| `NewSSEManager`        | Creates manager with client, optional verifier, logger         |
| `RegisterHandler`      | Registers an event handler by type (call before `Start`)       |
| `Start(ctx, nodeID)`   | Blocking SSE loop with automatic reconnection                  |
| `Shutdown()`           | Cancels internal context, causes `Start` to return             |
| `SetPollFunc(fn)`      | Overrides the default polling function (`FetchState`)          |
| `SetReconnectIntervals`| Configures backoff base and max intervals                      |
| `SetPollingFallback`   | Configures polling fallback threshold and interval             |
| `SetIdleTimeout(d)`    | Sets the SSE idle timeout used for connections opened by `Start` |
| `SetReprobeInterval(d)`| Sets how often pull-only mode re-probes the SSE endpoint (non-positive ignored) |
| `SetReconcileTrigger(t)`| Sets the trigger fired once after every successful SSE connect to cover replay gaps |
| `Mode()`               | Returns the current `DeliveryMode` (`streaming`, `pull_only`, `degraded_polling`) |
| `SetOnModeChange(fn)`  | Registers a callback invoked on every delivery-mode transition |

## EventVerifier

Pluggable interface for verifying signed event envelopes. The default `NoOpVerifier` accepts all events; the production `Ed25519Verifier` checks the signature.

```go
type EventVerifier interface {
    Verify(ctx context.Context, envelope Envelope) error
}
```

`Ed25519Verifier` is keyed by signing key id: it is built from the persisted `signing_key_id`/`signing_public_key` (the key registration returned, or a key a state pull installed later) and selects the verifying key by the envelope's `key_id`. The current key id is always accepted; a previous key id is accepted only during the rotation grace window (until `transition_expires`). The `signing_key_rotated` event installs a new current key via `Rotate`. `Install(key NodeStateSigningKey) (bool, error)` applies the `signing_key` block of a state pull: a key whose id and bytes equal the current pair changes nothing, and any other key replaces the current key and drops the grace entry, because a node trusts exactly one key of its Domain. `plexd up` calls it from a [dispatch handler](reconciliation.md#registered-dispatch-handlers) on every successful pull, keeps the installed key when the block is `null` or `Install` refuses the pulled key, and persists an accepted key that differs from the one on disk with `registration.CommitSigningKey`, so a restart starts from it. The signature covers `SignedMessage(env)`, the 64-byte SHA-512 digest of `CanonicalBytes(env)`, not the canonical bytes themselves. Under [`SetPullVerification`](#signed-pull) a pull with a signature reaches the dispatch handler only once `FetchState` walked its `key_changes` from the pair `Current() (string, ed25519.PublicKey)` returns, the current key id and public key, and verified the pull under the key the walk reached. `Current` does not copy the key: `Install` and `Rotate` replace it rather than change it, and a caller must not change it either. See [Event Verification](event-verification.md) for the full envelope shape, canonical form, staleness window, and rotation rules.

## EventDispatcher

Routes verified events to registered handlers by the envelope's `type`.

- Multiple handlers per event type (invoked sequentially in registration order)
- Handler errors are logged but do not block subsequent handlers
- Unhandled event types are logged at debug level and discarded
- Thread-safe handler registration via `sync.RWMutex`

## Event Type Constants

The SSE event set is organized in two tiers. Payloads of the reconcile-driving
types are opaque: the reconciler's state pull is authoritative, so those events
only request a reconcile. `session_revoked` is the exception: its payload names
the session to close before the reconcile. `session_connect` drives no reconcile
at all: its payload names a connection to open.

**Contract** — currently emitted by the control plane per the OpenAPI events document:

| Constant                   | Value                   | Dispatch target                             |
|----------------------------|-------------------------|---------------------------------------------|
| `EventNodeStateUpdated`    | `node_state_updated`    | `TriggerReconcile()`                        |
| `EventPolicyUpdated`       | `policy_updated`        | `policy.HandlePolicyUpdated` → reconcile    |
| `EventBridgeConfigUpdated` | `bridge_config_updated` | `bridge.HandleBridgeConfigUpdated` → reconcile |
| `EventActionRequest`       | `action_request`        | `TriggerReconcile()`                        |
| `EventSessionSetup`        | `session_setup`         | `TriggerReconcile()`                        |
| `EventPeerEndpointChanged` | `peer_endpoint_changed` | `TriggerReconcile()`                        |
| `EventNodeSecretsUpdated`  | `node_secrets_updated`  | `TriggerReconcile()`                        |
| `EventSessionRevoked`      | `session_revoked`       | `tunnel.Dispatcher.SessionRevokedHandler`: closes the named session, then `TriggerReconcile()` |
| `EventSessionConnect`      | `session_connect`       | `tunnel.Dispatcher.SessionConnectHandler`: opens the named connection of a live ssh or desktop session; no reconcile. Only a control plane with [plexsphere/plexsphere#928](https://github.com/plexsphere/plexsphere/issues/928) emits it |

`action_request` carries no dispatch of its own: action executions are delivered
in the `executions` block of the state pull, so the event only pulls the next
reconcile forward and the resulting pull carries the dispatch. `session_setup` is
the same optimisation for mediated access: the session is delivered in the
`sessions` block of that pull, and the event only pulls it forward.
`peer_endpoint_changed` works the same way for peer endpoints: each peer's direct
endpoint rides the `peers` block of the state pull as `SnapshotPeer.Endpoint`, and
plexd never decodes the event's payload.
`node_secrets_updated` carries the node's full secret inventory, but plexd never
decodes it, because the inventory rides the `secrets` block of the state pull,
which feeds the node API's secret index.

`session_revoked` is not a plain reconcile trigger. Its payload, an
`api.SessionRevocation`, names the session the control plane revoked, and
`plexd up` registers `tunnel.Dispatcher.SessionRevokedHandler` for it. A payload
that does not decode, or whose `session_id` is empty or differs from its `jti`,
closes nothing: the handler calls `TriggerReconcile()` and returns the error,
which the `EventDispatcher` logs at Error as `event handler failed`. Otherwise
the handler maps `revoke_reason` to a close reason: the four operator-driven
reasons (`operator_request`, `policy_violation`, `identity_compromise`,
`resource_decommissioned`) report `terminated_by` `operator_revoke`,
`ttl_expired` reports `ttl_expired`, and `idle_timeout` reports `idle_timeout`.
An empty or unrecognised reason reports `operator_revoke` and logs at Warn as
`session_revoked carries an unrecognised revoke_reason; reporting operator_revoke`.
The handler records the id in the tunnel dispatcher's revoked set, then, on its
own goroutine, closes the session with `SessionManager.CloseSession` and logs at
Info either `session_revoked closed the session` (with `session_id`,
`revoke_reason`, and `terminated_by`) or
`session_revoked names no live session; nothing to close` (with `session_id` and
`revoke_reason`). Only then does it call `TriggerReconcile()`, so the pull cannot
drain the session first and report it as `plexd_close`. The `session_ended` row
goes out through the `SessionManager`'s on-closed callback, like every other
close. A pull rendered before the revocation committed can still list the entry;
the tunnel dispatcher settles it instead of provisioning it and logs
`session was revoked by a signed event; not provisioning it` at Info, and a
listener such a pull was already binding when the event landed is closed with
the event's reason as soon as it is up. The revoked
set forgets the id once the entry leaves the block. A session leaving the
`sessions` block stays the teardown for a revocation whose event never arrives.

`session_connect` is not a reconcile trigger either. Its payload, an
`api.SessionConnectRequest`, names the ssh or desktop session a client attached
to and the one-time `connection_id` of the connection the node is asked to open,
and `plexd up` registers `tunnel.Dispatcher.SessionConnectHandler` for it
unconditionally, so a node with tunneling or ssh sessions off logs why it
refuses an ssh session's connection instead of dropping the event at Debug, and
a node that opted out of desktop sessions opens a desktop session's connection
to decline the attach with `turned_off`. A payload that does not decode
returns `tunnel: session_connect payload: <cause>`, and one whose `session_id`
or `connection_id` is empty returns
`tunnel: session_connect payload names no connection: session_id or connection_id is empty`;
the `EventDispatcher` logs either at Error as `event handler failed`, and
nothing opens. Otherwise the handler returns nil at once and, on its own
goroutine, calls `SessionManager.ConnectSession`, which opens the connection
through `OpenSessionConnection` with the identity's node id and serves the SSH
login of an ssh session, or negotiates the stream of a desktop session, on it.
It logs exactly one line carrying `session_id` and `connection_id`: Info
`session connection opened`, Info
`session_connect names no live session; not connecting`, Warn
`session_connect cannot be served on this node; not connecting` (with `error`),
Info `session closed while its connection opened; closed the connection`, or
Warn `session connection to the control plane failed` (with `error`, where an
`*APIError` names its status and code). plexd does not judge `expires_at`
against its own clock and does not retry a failed open, and the handler never
calls `TriggerReconcile()`. See
[Secure Access Tunneling](../networking/secure-access-tunneling.md#listener).

**Documented-coming** — named now so the agent can subscribe once the platform's 14-type taxonomy starts emitting them:

| Constant                   | Value                   | Dispatch target             |
|----------------------------|-------------------------|-----------------------------|
| `EventPeerRegistered`      | `peer_registered`       | `TriggerReconcile()`        |
| `EventPeerPSKAssigned`     | `peer_psk_assigned`     | `TriggerReconcile()`        |
| `EventPeerDeregistered`    | `peer_deregistered`     | `TriggerReconcile()`        |
| `EventPeerKeyRotated`      | `peer_key_rotated`      | `TriggerReconcile()`        |
| `EventRotateKeys`          | `rotate_keys`           | key rotator's `RotateNow`   |
| `EventSigningKeyRotated`   | `signing_key_rotated`   | `Ed25519Verifier.Rotate`    |

## ReconnectEngine

Manages SSE reconnection with exponential backoff and polling fallback.

### Backoff Parameters

| Parameter       | Default | Description                           |
|-----------------|---------|---------------------------------------|
| Base interval   | 1s      | Initial backoff delay                 |
| Multiplier      | 2x      | Exponential growth factor             |
| Max interval    | 60s     | Backoff cap                           |
| Jitter          | ±25%    | Random variation on each delay        |
| Polling fallback| 5 min   | Time before switching to polling      |
| Poll interval   | 60s     | How often to poll during fallback     |

### Failure Classification

| Error Type                                | Action                                          |
|-------------------------------------------|-------------------------------------------------|
| Network / 5xx                             | `RetryTransient` — exponential backoff          |
| `*ProxyConnectError`, any status          | `RetryTransient` — exponential backoff          |
| `proxyconnect` (`*net.OpError`)           | `RetryTransient` — exponential backoff          |
| `*UplinkError`, any status                | `RetryTransient` — exponential backoff          |
| `ErrControlPlaneKeyNotPinned`, `ErrPullRefused` | `RetryTransient` — exponential backoff    |
| 401 Unauthorized                          | `RetryAuth` — exponential backoff               |
| 429 Rate Limited                          | `RespectServer` — use Retry-After header        |
| 403 / 404                                 | `PermanentFailure` — stop reconnection          |
| 501 `signed_event_bus_not_provisioned`    | `RetryDescoped` — switch to pull-only delivery  |
| `ErrCredentialRefused`                    | `RetryAuth` — exponential backoff               |

The proxy, uplink, pin and refused-pull rows need no rule of their own: `ClassifyError` returns `RetryTransient` for every error that is not an `*APIError`, apart from `ErrCredentialRefused`. A `403` from the HTTP proxy is therefore retried and does not stop the stream or a registration, as the control plane's `403` does.

`ErrCredentialRefused` is classified ahead of the check for an `*APIError`, which would otherwise read it as a transient network error. It stands for the `401` the heartbeat already saw. Registration stops on `RetryAuth`, while the reconnect engine backs off on it exactly as on `RetryTransient`, polling fallback included: a `401` does not always mean the credential is gone, since a control plane whose credential store is briefly unavailable refuses every node at once. Each backoff step after a `401` logs a Warn `SSE credential refused, backing off`. While the heartbeat is parked (see [Credential Park](heartbeat-service.md#credential-park)), the gate refuses every connect and every poll before any request, so the stream sends nothing; the same line and a refused poll log at Debug then. The stream reconnects at its next attempt once the credential is accepted, at most 75s later while backing off and 60s later in the polling fallback. Only a 403 or 404 ends it.

A 501 carrying `signed_event_bus_not_provisioned` is classified ahead of the generic 5xx match: it is a durable descope of the event stream, not a transient error, so it is answered by pull-only delivery rather than backoff. A 501 with any other code, a 503 `event_stream_unavailable`, and network errors stay on the transient path.

### Delivery Modes

`SSEManager.Mode()` reports which channel currently delivers control-plane state, and `SetOnModeChange` fires on every transition:

| Mode               | Meaning                                                                                     |
|--------------------|---------------------------------------------------------------------------------------------|
| `streaming`        | The SSE event stream is attached and live.                                                  |
| `pull_only`        | The event stream is descoped (`RetryDescoped`). The engine stops polling entirely; the reconciler's own loop is the delivery channel, and SSE is re-probed once per `SSEReprobeInterval` (default 10m). |
| `degraded_polling` | The legacy transient fallback: after 5 minutes of failing SSE, the engine polls state every 60s while re-probing SSE. |

On a descope the engine enters `pull_only` immediately, with no backoff and no 5-minute polling-fallback window. A successful re-probe returns to `streaming` and resets backoff. During pull-only re-probes, 403/404 still propagate as permanent; any other error, a 401 included, keeps the engine in pull-only at the re-probe cadence.

### Reconnect-Triggered Pull and Cursor Reset

The server replays only sequences strictly greater than the client's `Last-Event-ID` cursor and never backfills an absent cursor. The client covers gaps itself: `SetReconcileTrigger` fires exactly one `TriggerReconcile()` after every successful SSE connect (HTTP 200). On a 400 while a cursor was set, the stream clears the cursor so the next connect tails from now — the reconcile pull covers the gap. The cursor is in-memory only, so a restart tails from now and the reconciler's first cycle covers the gap.

### State Machine

![The state machine of the SSE connection. It starts in Disconnected and moves to Connecting. From Connecting it moves to Connected; to Backoff on a transient error or a 401; to PullOnly on a 501 descope; and to Stopped on a 403 or 404, which ends the state machine. Connected returns to Connecting when the connection drops, Backoff returns when its delay has elapsed, and PullOnly returns on a re-probe every SSEReprobeInterval. When the threshold of 5 minutes is exceeded, Backoff moves to Polling, which returns to Connecting with a periodic SSE retry.](../../diagrams/core-sse-connection-states.svg)

Stopped is final: `ReconnectEngine.Run` returns the 403 or 404, `SSEManager.Start` returns with it, and nothing reconnects until plexd restarts.

## SSE Parser

W3C-compliant `text/event-stream` line protocol parser.

- Handles `event:`, `data:`, `id:`, `retry:` fields
- Multi-line `data:` fields concatenated with `\n`
- Comment lines (`:` prefix) ignored (used as keepalives)
- Tracks `Last-Event-ID` for reconnection replay
- `retry:` field updates reconnection interval via callback

## SSE Stream

`SSEStream` wraps the parser with HTTP connectivity, envelope parsing, verification, and dispatching.

- Connects via `ControlPlane.ConnectSSE` with `Accept: text/event-stream`
- `RequestTimeout` bounds only the setup: the wait for the response headers and, on a non-2xx answer, the read of its problem body. Headers that do not arrive in time fail with `ErrSSEConnectTimeout`, which `ClassifyError` treats as `RetryTransient`. A problem body that stalls still yields the status as an `*APIError`; its `code` is lost if it had not arrived, so a stalled `501` is classified as transient rather than descoped. An open stream is not cut by `RequestTimeout`: it ends when the control plane closes it, when the caller's context ends, when the body is closed, or when no byte arrives within the idle timeout (`SSEIdleTimeout`, 90s by default). The control plane's keep-alive comments, every 25s, keep a healthy stream from going idle
- Sends `Last-Event-ID` header on reconnection
- Parses each `data:` payload as an `Envelope`
- Passes envelope through `EventVerifier` before dispatching
- Dispatches on the verified envelope's `type`, not the frame's `event:` field
- Malformed events are logged and skipped without disconnecting
