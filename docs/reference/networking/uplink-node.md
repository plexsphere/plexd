---
title: Uplink Node
package: internal/uplink
---

# Uplink Node

A site may let only one or two machines reach the outside. Its other machines then cannot reach the control plane, so they can neither join nor be managed. An uplink Node is a node that may reach the control plane and carries the control-plane traffic of its site's nodes: it serves a TLS listener that answers `CONNECT` only, admits the source ranges and access keys that both its operator and the control plane allow, and connects only to the control plane and to the destinations the control plane lists. It copies the bytes of each tunnel without ending the TLS session inside it, so it reads none of what it forwards.

The control plane assigns the role in the pull's `uplink` block. plexd serves it only when the node's own configuration consents with `uplink.enabled: true`. This page covers the serving side, `internal/uplink`. Using an uplink Node, from a node or from an install, is not plexd's part yet, apart from the [curl recipe](#installing-through-an-uplink-node) below.

## Consent and the Role

`uplink.DispatchHandler` runs on every successful pull:

| Pull | `uplink.enabled` | Result |
|---|---|---|
| `uplink` absent or `null` | any | nothing changes |
| `serve` that `ValidateServe` refuses | any | nothing changes; Warn `uplink: invalid uplink block, keeping the role held` with `error` |
| `serve: null` | any | the listener stops, the held access keys are dropped, status `stopped` |
| `serve` set | false | nothing is served, status `not_consented`; Warn `uplink: the control plane assigns the uplink role, but uplink.enabled is false` with `listen_port` when the status becomes `not_consented` |
| `serve` set | true | the TLS key loads, the access keys are fetched, the role is applied; status `running` or `bind_failed`. A key that does not load gives status `stopped` and Error `uplink: TLS key unusable` with `path` and `error` |

Each pull retries what failed at the last one: the key load, the key fetches and a bind.

`ValidateServe` checks what the contract bounds in a `serve` block:

| Member | Rule | Error |
|---|---|---|
| `listen_port` | 1 to 65535 | `uplink: serve: listen_port <n> is not 1 to 65535` |
| `allowed_sources` | 1 to 32 entries | `uplink: serve: allowed_sources holds <n> entries, want 1 to 32` |
| `allowed_sources[i]` | a prefix without host bits | `uplink: serve: allowed_sources[<i>]: "<value>" is not a prefix without host bits` |
| `access_keys` | at most 8 entries | `uplink: serve: access_keys holds <n> entries, at most 8` |
| `access_keys[i].id` | a lowercase UUID | `uplink: serve: access_keys[<i>]: id "<value>" is not a lowercase UUID` |
| `access_keys[i].name` | not empty, no `:` | `uplink: serve: access_keys[<i>]: name "<value>" is empty or holds a ':'` |
| `destinations[i].host` | not empty | `uplink: serve: destinations[<i>]: host is empty` |
| `destinations[i].port` | 1 to 65535 | `uplink: serve: destinations[<i>]: port <n> is not 1 to 65535` |

The block's `uplinks` member lists an Area's serving uplink Nodes for the nodes that use them. This side does not read it.

## Configuration

```yaml
uplink:
  enabled: false            # consent to serve a role the pull assigns
  allowed_sources: []       # upper bound on the pull's ranges; unset or [] means no local bound
  access_keys:              # keys accepted beside the pull's
    - name: site-local
      secret_file: /etc/plexd/uplink-site-local.key
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Consent. Without it plexd serves no role and reports `not_consented` when the pull assigns one |
| `allowed_sources` | none | At most 32 prefixes without host bits. The listener admits only the part of the pull's ranges that lies inside them. Unset or empty applies no local bound |
| `access_keys` | none | At most 8 keys the listener accepts beside the pull's. `name` is the user-id a client sends: not empty, no `:`, not used twice. `secret_file` holds the secret |

`Validate` checks the section at start-up, in this order:

- `uplink: config: allowed_sources holds <n> entries, at most 32`
- `uplink: config: allowed_sources[<i>]: "<value>" is not a prefix without host bits`
- `uplink: config: access_keys holds <n> entries, at most 8`
- `uplink: config: access_keys[<i>]: name is required`, `... name "<value>" holds a ':'` or `... name "<value>" is already the name of access_keys[<j>]`
- `uplink: config: access_keys[<i>]: secret_file is required`

No secret is written inline. With `enabled: true`, `plexd up` reads each `secret_file` once, before the reconciler starts, and trims trailing `\r` and `\n`. A file it cannot read, or a secret that is not 32 to 256 bytes of 0x21 to 0x7E (the bounds the control plane's keys have), stops `plexd up` with `uplink: config: access_keys[<i>]: secret_file: <error>`. With `enabled: false` the files are not read and the section changes nothing. A configuration without the section validates as before.

## Admission

The role's **effective sources** are each pull prefix intersected with each local prefix: of every overlapping pair the narrower one is kept. Without local `allowed_sources` they are the pull's ranges. They are deduplicated and sorted. When none is left, the listener keeps running and admits no source, and each apply that produces this logs Warn `uplink: no source range is allowed by both the pull and uplink.allowed_sources` with `pull` and `local`.

The **destinations** are the host and port of `api.base_url` (443 for `https` and 80 for `http` when the URL names no port) and each `serve.destinations` entry, the host lowercased.

A connection runs through these steps in order. Each refusal ends it and names a reason:

1. At accept, the source address, unmapped from `::ffff:a.b.c.d`, must lie in an effective source. Otherwise the TCP connection is closed before any TLS byte (reason `source`). Above 256 connections in steps 2 to 7 (`maxPending`) a new one is closed at accept (reason `capacity`).
2. The TLS handshake and the request header must complete within 10 s (`handshakeTimeout`), the header within 8 KiB. A failure closes the connection (reason `handshake`). A request that does not parse, such as a `CONNECT` to the port `+443`, is answered `400` (reason `request`).
3. A method other than `CONNECT` is answered `405` with `Allow: CONNECT` (reason `method`). Then the source is checked once more against the role in force, since an apply may have narrowed it after the accept, and the connection is closed if it no longer lies inside (reason `source`).
4. When the role holds a key, from the pull or from the configuration, the request must carry `Proxy-Authorization: Basic` whose user-id names a key and whose password equals its secret, compared in constant time. Otherwise `407` with `Proxy-Authenticate: Basic realm="plexd uplink"` (reason `auth`). A pull key whose secret could not be fetched is still required and matches nothing. A pull key and a local key of the same name each match with their own secret.
5. The request target must be `host:port` with a port of 1 to 65535 and name a destination, the host compared without case. Otherwise the answer is `403` (reason `destination`, with `target`).
6. At 4096 open tunnels (`maxTunnels`) the answer is `503` (reason `capacity`).
7. The tunnel is dialed on the node's own path to the control plane, through `api.proxy_url` when it is set (see [`DialTunnel`](../core/control-plane-client.md#dialtunnel)), bounded by `api.connect_timeout`. A failure is answered `502` (reason `dial`, with `error`).
8. The answer is `HTTP/1.1 200 Connection established`. The deadlines are cleared and the bytes are copied both ways with 16 KiB buffers from a pool, the bytes the client sent behind its request first, so `maxTunnels` bounds the buffers at 128 MiB. EOF on one side half-closes the other, and the tunnel ends when both directions ended. No idle timeout applies, so an event stream lasts. Go's default TCP keepalive stays on for both sides.

`maxPending`, `maxTunnels` and `handshakeTimeout` are constants. `NewServer` copies them into the server, where tests lower them.

### Changes While Serving

Every apply checks the open tunnels against the new role and closes those whose source, key or destination it no longer allows; they log `revoked=true`. A tunnel admitted without a key is closed once a key becomes required, and one whose key changed its secret is closed too. A changed `listen_port` closes the old listener and binds the new one, and keeps the admitted tunnels. A bind failure leaves no listener and the status `bind_failed`, and the next apply binds again. `serve: null` closes the listener and every tunnel. The listener binds `:<listen_port>`, both families.

## Access Keys

A pull key arrives as an id and a name; its secret does not travel in the pull. On each apply that serves, plexd fetches each id it does not hold yet with [`FetchUplinkAccessKey`](../core/api-endpoints.md#get-uplink-access-key), its own node id as the uplink Node, one key after the other under one budget of 20 s per apply. The envelope opens with AES-256-GCM under the node's NSK with the additional data `plexsphere/tenancy/uplink-access-key/v1|<node_id>|<node_id>|<key_id>`, the ids lowercase. A secret outside 32 to 256 bytes of 0x21 to 0x7E counts as an envelope that does not open.

A failed fetch skips the key for this apply, and the next pull tries again:

| Failure | Log line |
|---|---|
| `404 uplink_access_key_not_found` | Warn `uplink: access key not found` with `key_id`, once per id |
| `503`, a network error, or the budget spent | Info `uplink: access key fetch failed, retrying with the next pull` with `key_id` and `error` |
| a control plane that does not serve the operation | Info `uplink: control plane does not serve access keys`; the remaining fetches of the apply are skipped, the local keys still work |
| an envelope that does not open | Warn `uplink: access key envelope does not open` with `key_id` |

An id the pull no longer names is dropped and its secret cleared at that apply. Secrets stay in memory: nothing is written to disk.

Local keys come from `uplink.access_keys` and are read once at start-up.

## The Listener's Key

The listener's key is `<data_dir>/uplink-tls.key`, an ECDSA P-256 key as a PKCS#8 PEM block `PRIVATE KEY`. The first apply that serves generates it, writes it atomically at mode 0600 and logs Info `uplink: generated TLS key` with `path` and `fingerprint`, so a node that never serves writes no file. A file with group or other permission bits logs Warn `uplink: TLS key file has unexpected permissions` with `path` and `mode`. A file that does not parse, or holds another key type, is never replaced: the role is reported `stopped` and Error `uplink: TLS key unusable` names the path, because a new key breaks every client's pin.

The **fingerprint** is the SHA-256 of the key's public key in PKIX DER, in padded standard base64, 44 characters: the form `curl --proxy-pinnedpubkey sha256//<fingerprint>` takes. plexd logs it in `uplink: listening` and reports it to the control plane. From the key file:

```sh
openssl pkey -in /var/lib/plexd/uplink-tls.key -pubout -outform DER | openssl dgst -sha256 -binary | base64
```

The certificate is self-signed in memory when the listener starts: subject CN `plexd uplink`, a random 128-bit serial, valid from one hour back for ten years, for server authentication, with no subject alternative name. Clients pin the key and do not verify the certificate. TLS 1.2 is the minimum. The key survives restarts and upgrades, so the fingerprint stays.

## The Status Report

The reporter sends [`PUT /v1/nodes/{id}/uplink-status`](../core/api-endpoints.md#put-uplink-status) on a goroutine of its own (17h of `plexd up`): on every change of the status and once per `heartbeat.interval` (30 s by default). It retries nothing within a tick and sends nothing before the first pull applied the block.

| State | Members |
|---|---|
| `running` | `listen_port`, `bound_seconds` (whole seconds since the bind, at most 315360000), `fingerprint`, `addresses` |
| `bind_failed` | `listen_port` |
| `stopped` | none |
| `not_consented` | none |

`addresses` are the addresses a client on the site can dial: the unicast addresses of the interfaces that are up, without loopback, link-local, multicast and unspecified addresses, without the mesh interface and the mesh IP. They are deduplicated, IPv4 before IPv6, sorted, at most 8. Each apply and each tick scans them again. A changed set sends a report at once and hands the host firewall guard the new interfaces. A `running` status without an address is reported `stopped`, and Warn `uplink: no address to report, reporting stopped` with `listen_port` is logged once until an address appears.

The reporter sends while `uplink.enabled` is true or while the role was assigned without consent: a node without consent from which the pull withdraws the role sends one `stopped`, then nothing.

At shutdown it sends `stopped`, bounded by 5 s, when the control plane accepted a report of this process, and logs Info `uplink status: reported stopped at shutdown`.

## Host Firewall

On Linux `plexd up` hands the [host firewall guard](./host-firewall.md#the-input-port) the listener's port, its effective sources and the interfaces that carry the reported addresses. When a foreign input base chain drops a connection to the port, the guard inserts an accept per source at the head of that chain, commented `plexd uplink <port> <prefix>`, or, when `policy.open_host_firewall` is false, logs the rule to add. `serve: null` and shutdown remove the accepts. The legacy iptables `INPUT` chain is not read.

macOS and Windows build no guard. There, allow inbound TCP to `listen_port` from the effective sources in the host's firewall yourself.

## Installing Through an Uplink Node

A machine that reaches the control plane only through an uplink Node can fetch through it with curl:

```sh
curl -p --proxy https://<uplink>:<port> --proxy-insecure \
  --proxy-pinnedpubkey sha256//<fingerprint> \
  --proxy-user <name>:<secret> <url>
```

- `-p` makes curl send `CONNECT` for an `http://` URL too.
- `--proxy-insecure` is required: the certificate is self-signed, so `--proxy-pinnedpubkey` alone fails with exit 60. The pin is what authenticates the listener.
- A refused `CONNECT` exits 56; `-w '%{http_connect}'` prints its status (`407`, `403`).
- curl 8.14.1 and 8.23.0 enforce the proxy pin: a wrong pin exits 90 before the `CONNECT`, so the credentials never leave the client. curl 8.5.0, the version of Ubuntu 24.04, ignores the proxy pin and sends the credentials to any listener (measured 2026-12-05). Use a curl that enforces the pin.

## Log Lines

All carry `component=uplink`.

| Level | Message | Attributes |
|---|---|---|
| Info | `uplink: listening` | `port`, `fingerprint` |
| Info | `uplink: listener stopped` | `port` |
| Warn | `uplink: listener cannot bind` | `port`, `error` |
| Info | `uplink: tunnel closed` | `source`, `destination`, `key` (the name, empty without), `bytes_up`, `bytes_down`, `duration`, `revoked=true` when an apply closed it |
| Info | `uplink: connection refused` | `source`, `reason`, `target` for `destination`, `error` for `dial`; at most one line per reason per 10 s, the next one with `suppressed=<n>` |
| Warn | `uplink: no source range is allowed by both the pull and uplink.allowed_sources` | `pull`, `local` |
| Info | `uplink: generated TLS key` | `path`, `fingerprint` |
| Warn | `uplink: TLS key file has unexpected permissions` | `path`, `mode` |
| Error | `uplink: TLS key unusable` | `path`, `error` |
| Warn | `uplink: invalid uplink block, keeping the role held` | `error` |
| Warn | `uplink: the control plane assigns the uplink role, but uplink.enabled is false` | `listen_port` |
| Warn | `uplink: access key not found` | `key_id` |
| Info | `uplink: access key fetch failed, retrying with the next pull` | `key_id`, `error` |
| Info | `uplink: control plane does not serve access keys` | |
| Warn | `uplink: access key envelope does not open` | `key_id` |
| Info | `uplink status: reported` | `state`, `listen_port`, `fingerprint`, `addresses`, on a change of what is reported |
| Warn | `uplink: no address to report, reporting stopped` | `listen_port` |
| Info | `uplink status: control plane does not accept uplink status reports, retrying every interval` | |
| Info | `uplink status: control plane accepts uplink status reports` | |
| Warn | `uplink status: rejected, this node was removed` | `code` |
| Warn | `uplink status: send failed` | `error` |
| Info | `uplink status: reported stopped at shutdown` | |
| Warn | `uplink status: shutdown report failed` | `error` |

No line carries a secret or a `Proxy-Authorization` value.

## Wiring in plexd up

`plexd up` builds the server after the host firewall guard, from the `uplink` section, `data_dir`, `api.base_url`, `api.connect_timeout`, the client's `DialTunnel`, the mesh interface's name and the mesh IP, which it reads at every scan because it moves with a readdress. It registers the dispatch handler for every node, since the control plane may assign the role to any node, and starts the reporter as goroutine 17h. At shutdown it stops the server before it closes the guard, so the guard's sweep runs after the listener is gone. A stopped server serves no pull the reconciler still applies.

```go
func NewServer(cfg ServerConfig) (*Server, error)
func (s *Server) Apply(serve *api.NodeStateUplinkServe, pullKeys map[string]string) error
func (s *Server) Stop()
func (s *Server) RefreshAddresses() []netip.Addr

func NewKeys(fetcher AccessKeyFetcher, nodeID string, nsk []byte, logger *slog.Logger) *Keys
func DispatchHandler(srv *Server, keys *Keys, consent bool, logger *slog.Logger) reconcile.DispatchHandler
func NewStatusReporter(interval time.Duration, nodeID string, client StatusClient, tracker *StatusTracker, srv *Server, logger *slog.Logger) *StatusReporter

func LoadOrGenerateKey(dataDir string, logger *slog.Logger) (*ecdsa.PrivateKey, error)
func Fingerprint(pub crypto.PublicKey) (string, error)
```

`Apply` after `Stop` serves nothing and returns `ErrStopped`.

## Tests

`internal/uplink` tests the configuration, the key and its fingerprint against an `openssl` vector, every admission step and refusal against a real listener, revocation, a port change, a failed bind, the access key fetches against a sealed envelope, the dispatch handler's table, and the reporter on a fake clock. `cmd/plexd/cmd` tests that `plexd up` hands the guard the port and `nil` after `serve: null`, and that a bad section stops it. Phase 21 of the [systemd E2E test](../development/systemd-e2e-test.md#_21-serving-as-an-uplink-node) runs the listener under the unit with curl as the client.
