---
title: Systemd E2E Test
package: test/e2e/systemd
feature: PXD-0040
---

# Systemd E2E Test

Validates that plexd runs correctly as a systemd service by deploying it inside a privileged Ubuntu container with systemd as PID 1. The test installs the plexd binary and the production `plexd.service` unit file, starts the service via `systemctl`, polls the mock-api assertion endpoint to verify registration, heartbeat, state retrieval, capabilities reporting, state convergence, and observability forwarding (metrics, logs, audit), checks that the mesh DNS resolver registers with the container's systemd-resolved, answers through it and forwards to the mock's DNS stub, and that the link keeps its DNS scope when a pull moves the node's mesh address, turns the node into a bridge that serves public ingress rules under the unit's `CAP_NET_BIND_SERVICE`, ends TLS at the bridge with the certificate of a Secret and with one it obtains from Pebble, Let's Encrypt's test CA, routes the requests of `terminate` rules with request conditions that share a host by path prefix and header, spreads the connections and requests of a rule over its targets and moves a connection off a target that refuses it, checks the bridge's ingress status report, closes every ingress listener for a block that does not enable ingress and on a bridge that opts out with `bridge.ingress_enabled: false`, serves the desktop relay over UDP and over TLS under a relay host whose certificate it obtains from Pebble, relays a datagram to a mesh peer through the pinhole it opens in the mesh firewall's default deny, reports the relay's state, and opts out with `bridge.desktop_relay_enabled: false`, serves a `wireguard` user access provider through which a device reaches a mesh node with the bridge's mesh address, also after a pull moves that address and moves it back, lowers the MSS of the device's forwarded TCP to `plexd0`'s MTU minus 40, reports each provider's state, keeps the provider's key across a restart and a killed process, and opts out with `bridge.user_access_enabled: false`, serves a `wireguard` site-to-site tunnel through which a host of a remote site reaches a mesh node with the bridge's mesh address and a mesh node reaches the site under the bridge's policy, reports each tunnel's state, keeps the tunnel's key across a restart and a killed process, and opts out with `bridge.site_to_site_enabled: false`, makes the bridge a border Node of an Area that forwards between two of its mesh peers with the source unchanged and ahead of its policy, opens that path and the bridge's access paths in a host firewall that drops forwarded traffic, opens them again after a firewall reload, reports them in the heartbeat while `policy.open_host_firewall` is false, and stops when the pull no longer marks it, reaches the control plane through an HTTP proxy, as the unit with the mock's CA pinned and with `plexd join`, which refuses `api.tls_insecure_skip_verify` beside a proxy or uplink Nodes, applies the agent settings a pull delivers and reports them key by key, among them a proxy it trials, keeps across a restart and rolls back when no pull succeeds through it, keeps a pinned setting and refuses every delivered setting under `agent_settings.accept: false`, takes the time from the NTP servers a pull delivers and answers NTP queries on port 123 under the unit's `CAP_NET_BIND_SERVICE`, on every address of the host while the pull marks it as a time server, also after a restart without the control plane, reports whether it serves, and opts out with `time_server.enabled: false`, registers with `plexd join` through `api.tls_ca_file` and with the mock's CA pinned in `api.pinned_keys` or `PLEXD_API_PINNED_KEYS` against the mock's TLS listener for the control plane, and checks that join refuses a pin that names no key of the mock's chain, then verifies clean shutdown.

## Container Topology

![Eleven containers share the Docker network plexd-systemd-e2e. In the systemd container, Ubuntu 24.04 with systemd as PID 1, systemd manages plexd.service. plexd calls mock-api, which listens on port 8080 for HTTP and on port 8443 for TLS and serves /v1/health. turnprobe in mock-api reaches the desktop relay of plexd over TURN on ports 3478 and 443. plexd connects to the rule targets on the ingress target, which serves TLS on ports 9441 to 9443 and a banner on port 9022 and carries openssl and nc, and the ingress target probes plexd. plexd talks ACME to pebble, Let's Encrypt's test CA, on port 14000 over HTTPS, and pebble validates plexd with TLS-ALPN-01 on port 443. The device, with wg0 at 10.77.0.2 and an nc probe, reaches plexd over WireGuard on port 51900, a wg-ua- interface of the bridge. The mesh node, with wg0 at 10.99.0.3 and nc listening on port 7101, peers with plexd over WireGuard on plexd0 port 51820. The site, with wg0 at 10.40.0.1/16 and nc listening on port 7201, is the remote end of a site-to-site tunnel of the bridge, a wg-s2s- interface on port 51930. The area node, with wg0 at 10.99.0.2 and the address 10.62.0.1 of another Area with a listener on port 7301, peers with plexd over WireGuard on plexd0 port 51820. The relay peer, with wg0 at 10.99.0.2, a UDP echo on port 7311 and a UDP sink on port 7312, peers with plexd over WireGuard on plexd0 port 51820. plexd asks NTP server a, which is one hour ahead, and NTP server b, which is two hours ahead, for the time on UDP port 123.](../../diagrams/development-systemd-topology.svg)

| Container | Image | Source | Purpose |
|-----------|-------|--------|---------|
| `plexd-e2e-mockapi` | `mockapi:e2e-systemd` | `test/e2e/mockapi/Dockerfile` | Fixture-based mock Central API, tracks call counters, answers DNS on port 53, serves the control plane API over TLS on port 8444 and runs two CONNECT proxies in front of it, a plain one on port 8445 and a TLS one on port 8446 |
| `plexd-e2e-systemd` | `plexd-systemd:e2e` | `test/e2e/systemd/Dockerfile` | Ubuntu 24.04 with systemd as PID 1, runs plexd as a real service |
| `plexd-e2e-ingress-target` | `plexd-ingress-target:e2e` | `test/e2e/meshpeer/Dockerfile` | Alpine with `openssl`, `netcat-openbsd`, `socat`, `curl`, `chrony` and `http-target.sh`; started by phase 16, serves the ingress rules' targets, a UDP echo server and two HTTP servers that write back the request head they read among them, and runs the probes and the NTP client of phase 27 at `eth0` |
| `plexd-e2e-pebble` | `ghcr.io/letsencrypt/pebble:2.10.3`, pinned by digest | Pebble's release image, with `test/e2e/systemd/pebble-config.json` mounted | Pebble, Let's Encrypt's test CA; started by phase 16 with the network alias `pebble`, issues the certificate of the `acme` rule after it validated the bridge over TLS-ALPN-01 on port 443 |
| `plexd-e2e-relay-peer` | `plexd-ingress-target:e2e` | `test/e2e/meshpeer/Dockerfile` | The same image; started by phase 17 with `NET_ADMIN` and `--init`, the fixture's peer `...a0b1` on a `wg0` of its own at `10.99.0.2`, the target of the desktop relay's allocations, with a UDP echo on port 7311 and a UDP sink on port 7312; removed at the end of phase 17 |
| `plexd-e2e-relay-holder` | `plexd-ingress-target:e2e` | `test/e2e/meshpeer/Dockerfile` | The same image; started by step 3 of phase 17 with `--network container:plexd-e2e-systemd`, holds UDP port 3478 of the bridge with `socat -u UDP4-RECV:3478 OPEN:/dev/null` while plexd starts, and is removed in the same step |
| `plexd-e2e-meshnode` | `plexd-ingress-target:e2e` | `test/e2e/meshpeer/Dockerfile` | Alpine with `wireguard-tools`, `iproute2` and `netcat-openbsd`; started by phase 18 with `NET_ADMIN`, the fixture's mesh peer `...a0b2` on a `wg0` of its own at `10.99.0.3`, and listens on port 7101; phase 27 runs its NTP client over the mesh here |
| `plexd-e2e-device` | `plexd-ingress-target:e2e` | `test/e2e/meshpeer/Dockerfile` | The same image; started by phase 18 with `NET_ADMIN`, a device of a `wireguard` user access provider on a `wg0` of its own at `10.77.0.2`, and runs the probe to the mesh node |
| `plexd-e2e-site` | `plexd-ingress-target:e2e` | `test/e2e/meshpeer/Dockerfile` | The same image; started by phase 19 with `NET_ADMIN`, the remote site of a `wireguard` site-to-site tunnel on a `wg0` of its own at `10.40.0.1/16`, listens on UDP 51940 and on TCP 7201, and runs the probe to the mesh node |
| `plexd-e2e-area` | `plexd-ingress-target:e2e` | `test/e2e/meshpeer/Dockerfile` | The same image; started by phase 20 with `NET_ADMIN`, the fixture's peer `...a0b1` on a `wg0` of its own at `10.99.0.2`, holds `10.62.0.1`, an address of another Area, and listens on TCP 7301 |
| `plexd-e2e-ntp-a` | `mockapi:e2e-systemd` | `test/e2e/mockapi/Dockerfile` | The mock's image, run with `-addr :8080 -ntp-addr :123`; started by phase 27, an NTP server one hour ahead of the clock all containers share, which the phase sets through `POST /test/configure-ntp`; removed at the end of phase 27 |
| `plexd-e2e-ntp-b` | `mockapi:e2e-systemd` | `test/e2e/mockapi/Dockerfile` | The same as `plexd-e2e-ntp-a`, two hours ahead |
| `plexd-e2e-ntp-holder` | `plexd-ingress-target:e2e` | `test/e2e/meshpeer/Dockerfile` | The same image as the ingress target; started by steps 1 and 10 of phase 27 with `--network container:plexd-e2e-systemd`, holds UDP port 123 of `127.0.0.1` with `socat -u UDP4-RECV:123,bind=127.0.0.1 OPEN:/dev/null`, and is removed in step 2 and in step 10 |

The figure leaves out `plexd-e2e-relay-holder` and `plexd-e2e-ntp-holder`, which hold a port in the systemd container's network namespace.

Phases 17 to 22 also run short-lived containers of the same image with `--network container:plexd-e2e-systemd` and `NET_ADMIN`, which share the systemd container's network namespace: the systemd image carries neither `ip` nor `wg` nor `nft`, so they read the kernel state of `plexd0`, the mesh chains of `table inet plexd`, the sockets of the desktop relay, the state of the provider's interface and of the tunnel's interface and its route, and the table `ip plexd-mss`, and phase 20 writes and reads the host firewall table `ip filter` through them, and phase 22 the table `inet filter`. Phase 22 also runs one on the suite's network for each curl client of the uplink listener, and phase 27 one in the systemd container's namespace for each NTP client that asks `127.0.0.1`. They are removed as they exit. Phase 17 runs [`turnprobe`](mock-api-server.md#turnprobe), the TURN client of its probes, in the mock's container with `docker exec`.

The systemd image installs `dbus` and `systemd-resolved` next to `systemd`, `systemd-sysv`, `curl`, `ca-certificates`, `jq`, `openssh-client`, and `sshpass`. Both install enabled, so the container boots with a system bus and its own systemd-resolved, which plexd registers its mesh DNS resolver with. Docker mounts its own `/etc/resolv.conf` (`nameserver 127.0.0.11`) over the one the package would link, so systemd-resolved runs in foreign mode with Docker's DNS as its global server, `nsswitch.conf` keeps `hosts: files dns`, and the mesh DNS phases ask systemd-resolved directly with `resolvectl`. Every `resolvectl` call runs inside the container through `docker exec` and reaches the container's systemd-resolved, never the host's.

## Test Phases

### 1. Pre-flight checks

Verifies that `docker`, `curl`, and `jq` are available on `$PATH`. Exits immediately if any tool is missing.

### 2. Pre-cleanup

Removes any leftover containers and network from a previous run (handles the case where a prior run was killed with SIGKILL and the trap did not fire).

### 3. Image build

Builds the mock-api image, the systemd container image, and cross-compiles the plexd binary using a Go Alpine container. The Go version is extracted from `go.mod`.

### 4. Network and container startup

Creates a Docker bridge network and starts the mock API and the systemd container on it; phase 16 starts the ingress target and Pebble on the same network, phase 17 the relay peer, phase 18 the mesh node and the device, phase 19 the site, phase 20 the area node, and phase 27 the two NTP servers. The mock API runs with `-addr :8080 -dns-addr :53 -api-tls-addr :8444 -proxy-addr :8445 -proxy-tls-addr :8446 -proxy-target mock-api:8444 -proxy-credentials e2e:proxy-secret`, so it also serves its DNS stub (see [the mock API server](mock-api-server.md)) on UDP and TCP port 53, which step 5b of the mesh DNS phase forwards to, and the control plane API over TLS on port 8444, which phase 23 reaches through the mock's [uplink stand-ins](mock-api-server.md#put-test-uplink-standins-name), started at run time on ports 8447 and 8448, phase 24 through stand-ins on ports 8450 to 8452 that the unit's plexd discovers in the DNS stub's [DNS-SD records](mock-api-server.md#put-test-dnssd-domain) and over mDNS, phase 25 through the [CONNECT proxies](mock-api-server.md#get-test-proxy) on ports 8445 and 8446 and a stand-in on port 8449, phase 26 through the same two proxies, and phase 28 directly. The image runs as uid 65534, and Docker sets `net.ipv4.ip_unprivileged_port_start` to `0` in the container, so the port binds. The systemd container runs with `--privileged`, `--cgroupns=host`, and cgroup volume mounts for full systemd functionality.

### 5. Service installation

Copies the plexd binary, the production `deploy/systemd/plexd.service` unit file, the two session helper units (`plexd-session-helper.socket`, `plexd-session-helper@.service`) and the upgrade helper unit (`plexd-upgrade-helper.service`) into the systemd container. Fetches the mock's CA from `GET http://localhost:18080/test/tls-ca` on the host, fails when the fetch fails or the body is empty, and writes it to `/etc/plexd/mock-ca.pem` (mode 0644) in the container, which the three local endpoints of `config.yaml` name in `tls_ca_file`. Writes `config.yaml` pointing at the mock-api container and the bootstrap token to `/etc/plexd/bootstrap-token` (mode 0600), before the service starts so the unit can grant write access to it, and creates `/etc/plexd/hooks` as `plexd install` would. Runs `systemctl daemon-reload` and `systemctl enable --now plexd`, then checks that `systemctl is-active plexd-session-helper.socket` prints `active`: `plexd.service` wants the socket and names it in `Also=`.

### 6. Assertion polling

Polls `GET http://localhost:18080/test/assertions` every 3 seconds for up to 60 seconds (configurable via `TIMEOUT`).

### 7. Request body validation

Uses `GET /test/last-request/{endpoint}` to verify the content of request payloads:

| Endpoint | Validated Fields |
|----------|-----------------|
| `register` | `bootstrap_token`, `project_id`, `resource_handle`, `nonce` (each non-empty) |
| `heartbeat` | Valid JSON with `client_now` (RFC 3339), `binary_checksum` (32-byte base64 digest), `binary_version` (non-empty) and `nat_summary` (a JSON object); `platform.os` is `linux`, `platform.arch` is the container's `dpkg --print-architecture`, `platform.kernel` is the host's `uname -r`, since a container shares the kernel, `platform.distribution` is the container's `PRETTY_NAME` (`. /etc/os-release && printf %s "$PRETTY_NAME"`), and `control_plane_path` is `{"kind":"direct"}` |
| `capabilities` | `binary_version` (non-empty), `binary_checksum` (32-byte base64 digest), eleven `builtin_actions`; `binary` and `plexd_hooks` absent |

### 8. Spent token cleanup

The unit keeps `/etc` read-only and grants write access to `/etc/plexd/bootstrap-token` alone, so plexd cannot unlink the token it spent and empties the file instead. The phase fails unless `stat -c %s /etc/plexd/bootstrap-token` prints `0`, `journalctl -u plexd` contains `token file emptied, it could not be removed`, and the journal contains neither `failed to delete token file` nor `hook watcher stopped`. One journal line must also carry `msg="heartbeat reports the node platform and control-plane path"` and `os=linux`, the Info line plexd logs once when it reads the platform.

### 9. Periodic loop verification

Waits up to 60 seconds for `heartbeat_count`, `metrics_count`, and `logs_count` to reach >= 2, proving that periodic loops run continuously. Logs work via journald in the systemd container. Audit is tested separately via restart.

### 10. Audit forwarding via service restart

The `ProcessSource` uses `sync.Once` to emit a single `process_start` audit entry per process lifetime. The test restarts the plexd service via `systemctl restart plexd`, creating a new process with a fresh `ProcessSource`, and verifies `audit_count` increases.

### 11. Local endpoint delivery

Polls `GET /test/assertions` until `local_metrics_count`, `local_logs_count`, and `local_audit_count` are all >= 1 (timeout: 60s). Validates that the local endpoint credential chain works with systemd: NSK from registration → secret fetch → AES-256-GCM decryption → Bearer token → HTTPS POST to `plexd-e2e-mockapi:8443`. plexd verifies the mock's leaf there against `/etc/plexd/mock-ca.pem`, which each `local_endpoint.tls_ca_file` names, so the phase also proves that key.

### 12. Mediated ssh session

Drives a mediated ssh session through the sessions block, the socket-activated session helper and a real OpenSSH client, over connections plexd opens to the mock. An ssh session binds no listener, so every login goes through the mock's relay: the helper `session_connect <session_id>` posts to `POST /test/session-connect` and prints the relay port, and `ssh_in_node` takes a session id, opens a connection with that helper, and runs `sshpass -e ssh … -p <port> <user>@plexd-e2e-mockapi <command>` inside the container (`docker exec`). Once the client connects, the mock broadcasts a signed `session_connect` event, plexd opens the WebSocket, and the mock splices the client onto it, so every login runs over a connection plexd opened. The image carries `openssh-client`, `sshpass`, an unprivileged user `e2e` and `toor`, a second name of user id 0. Each login uses `-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1`; the last option makes a refused token end ssh with `255` instead of sshpass giving up on a second prompt. Tokens come from `POST /test/session-token`.

1. Configures an `ssh` entry for `root` and waits up to 60 s for its `session_started` row; without one it prints `journalctl -u plexd` and fails. It also fails when the row carries `listener_endpoint`.
2. Runs `id -un` as `root` and expects `root`, then a last session activity body with `ssh.command == "id -un"` and `ssh.exit_code == 0`.
3. Checks that `/etc/plexd/session-signing-key` has mode `644` and holds `signing_public_key` from `identity.json`, the key the helper pinned on its first run.
4. Records `session_activity_count`, adds an entry for `e2e`, waits for the counter to rise, and checks that the last body is an ssh `session_started` row, because started rows no longer differ by endpoint. It then expects `id -un` to print `e2e`, which proves the helper switched uid.
5. Expects `exit 3` to exit `3`, and a token minted for another session id to end with `255` and `Permission denied`.
6. Adds an entry for `toor`, waits up to 60 s for its `session_started` row, and logs in with a token that does not deny the superuser: `id -u` prints `0`, where `id -un` would print `root`. Logins as `toor` and as `root` with tokens that carry `superuser_denied` then end with `255` and `Permission denied` and leave `session_activity_count` as it was, and `journalctl -u plexd` has an `ssh login refused` line with `user=toor` that says the session may not run as the superuser. A login as `e2e` with such a token still prints `e2e`.
7. Drains the block, waits up to 60 s for `session_activity_count` to rise by 3, and requires one accepted `session_ended` row for each of the three sessions and `session_activity_rejected_count` unchanged: the rows post for sessions the mock already holds as revoked, and the mock, like the control plane, records the ending row of such a session once, so all three are accepted, as the tcp drain is in the docker suite. The last body is an ssh `session_ended` row with `terminated_by` `plexd_close`.
8. Opens a connection for the drained `sess-e2e-ssh-root`. plexd finds no live session and opens nothing, so the `ssh` attempt exits `255`, `session_connection_timeout_count` rises by 1, `session_connection_count` does not move, and `journalctl -u plexd` contains `session_connect names no live session; not connecting`.

### 13. Mesh DNS through systemd-resolved

plexd answers the `dns` block of its state pull on its own mesh IP, `10.99.0.1:5354`, and registers that server with the container's systemd-resolved for the mesh zones on `plexd0` (see [Mesh DNS](../networking/mesh-dns.md)). The mock's fixture block has the search domain `app.e2e.internal`, the zones `app.e2e.internal` and `e2e.internal`, the reverse zone `0.99.10.in-addr.arpa`, the hosts `node-1`, `peer-1` and `peer-2` under `app.e2e.internal` at `10.99.0.1` to `10.99.0.3`, and eight records (see [the mock's fixture](mock-api-server.md)): the `A` records `192.0.2.10` and `192.0.2.11` and the `AAAA` record `2001:db8::10` at `db.e2e.internal`, the `SRV` record `0 5 5432 db.e2e.internal` at `_db._tcp.app.e2e.internal`, the `MX` record `10 mail.example.com` and the `TXT` record `"v=e2e" "owner=plexd"` at `e2e.internal`, and the CNAMEs `alias.app.e2e.internal` to `peer-2.app.e2e.internal` and `ext.e2e.internal` to `ext.example.com`. Every query runs `resolvectl query <name>` inside the container. An answer counts only when its line reads `<name>: <value>` and ends in `-- link: plexd0`. `resolvectl` prints every further address of a name on an indented line of its own, which must end in `-- link: plexd0` too. A query for one record type adds `--type=<type>`, and its answer counts only when a line starts with `<name> IN <type> <data>` and ends in `-- link: plexd0`. A failure counts as an NXDOMAIN only when it reads `'<name>' not found`, and as a NODATA only when it reads `'<name>' does not have any RR of the requested type`. `resolvectl` wraps a long domain list onto the next line, so the phase compares domain lists word by word. Every check fails the suite.

1. **Interface.** `/sys/class/net/plexd0` must exist. No earlier phase depends on the WireGuard interface, and the resolver listens on its mesh IP.
2. **Registration.** It polls `resolvectl status plexd0` every 2 seconds for up to 30 seconds until its `DNS Servers:` line is exactly `10.99.0.1:5354`. plexd registers on the first pull after a start, and the last start was the audit phase's restart, so the registration is normally in place already. The output must then hold the words `app.e2e.internal`, `~e2e.internal`, `~0.99.10.in-addr.arpa` and `-DefaultRoute`, and `resolvectl domain plexd0` must list exactly `app.e2e.internal`, `~0.99.10.in-addr.arpa` and `~e2e.internal`: the search domain once, and no routing domain for `app.e2e.internal`, which `~e2e.internal` covers. The journal must hold a `mesh dns registered with systemd-resolved` line of the running process (`plexd[<MainPID>]:`) with `interface=plexd0` and `server=10.99.0.1:5354`.
3. **Names.** `peer-1.app.e2e.internal` must answer `10.99.0.2` on `plexd0`. The bare `peer-1` must answer `10.99.0.2` on `plexd0` as `(peer-1.app.e2e.internal)`, through the search domain. `10.99.0.3` must answer `peer-2.app.e2e.internal` on `plexd0`, through the reverse zone. `nope.app.e2e.internal` must fail with `not found`.

   3b. **Records.** `db.e2e.internal` must answer `192.0.2.10`, `192.0.2.11` and `2001:db8::10`, each on `plexd0`. `alias.app.e2e.internal` must answer `10.99.0.3` on `plexd0` as `(peer-2.app.e2e.internal)`: plexd follows the CNAME inside its zones and answers it together with the address of `peer-2`. `--type=SRV _db._tcp.app.e2e.internal` must print `_db._tcp.app.e2e.internal IN SRV 0 5 5432 db.e2e.internal`, `--type=MX e2e.internal` must print `e2e.internal IN MX 10 mail.example.com`, and `--type=TXT e2e.internal` must print `e2e.internal IN TXT "v=e2e" "owner=plexd"`, each on `plexd0`. `--type=MX db.e2e.internal` must fail with `does not have any RR of the requested type`. `ext.e2e.internal` is not asked for here: its target lies outside the mesh zones, and systemd-resolved would follow it through Docker's DNS.
4. **Other names.** The mock API's container name, qualified with the network's name, `plexd-e2e-mockapi.plexd-systemd-e2e`, must answer the address `docker inspect` gives for the container on `plexd-systemd-e2e`, and the output must not name `plexd0`: Docker's DNS answers it as systemd-resolved's global server. The bare container name cannot be used, because systemd-resolved sends no single-label name to a DNS server.
5. **A changed block.** It reads the live snapshot, requires its `dns.hosts` to carry `peer-1.app.e2e.internal` at `10.99.0.2` once, renames that host to `db-1.app.e2e.internal`, and adds the zone `ops.e2e.test` and the host `gw.ops.e2e.test` at `10.99.0.4`. In `dns.records` it sets the `A` record `192.0.2.10` of `db.e2e.internal` to `192.0.2.20`, removes `ext.e2e.internal`, adds the CNAME `mock.e2e.internal` to `plexd-e2e-mockapi.plexd-systemd-e2e`, the name step 4 resolves, and adds eight `TXT` records at `big.e2e.internal`, each with one string: a digit from `0` to `7`, `-` and 200 times `x`. It sorts the records by `fqdn`, then `type`, as the control plane serves them, and posts the result to `POST /test/configure-state`, so every other block travels back verbatim. No event nudges plexd: the heartbeat answers `reconcile: true`, so a pull comes about every 30 seconds. The phase polls every 3 seconds for up to 90 seconds until `resolvectl domain plexd0` lists `~ops.e2e.test`, `db-1.app.e2e.internal` answers `10.99.0.2` on `plexd0`, `gw.ops.e2e.test` answers `10.99.0.4` on `plexd0`, `peer-1.app.e2e.internal` fails with `not found`, `db.e2e.internal` answers `192.0.2.20` and `192.0.2.11` on `plexd0` and no longer `192.0.2.10`, and `ext.e2e.internal` fails with `not found`. `gw.ops.e2e.test` is asked for only once `plexd0` routes its zone, so no query for it leaves through the global server. `ext.e2e.internal` is asked for only once `db.e2e.internal` answers the changed records: before that pull plexd still answers the CNAME to `ext.example.com`, and systemd-resolved would follow it through Docker's DNS, which on an offline runner can stall each pass. The domain list must then be exactly `app.e2e.internal`, `~0.99.10.in-addr.arpa`, `~e2e.internal` and `~ops.e2e.test`, and `systemctl show -p MainPID --value plexd` must print the PID it printed before the post. The query for `mock.e2e.internal` must then exit 0 with the line `mock.e2e.internal: <address>`, the address step 4 checks, and with `(plexd-e2e-mockapi.plexd-systemd-e2e)`, and that line must not end in `-- link: plexd0`: plexd answers the CNAME alone, and systemd-resolved follows it through Docker's DNS. `--type=TXT big.e2e.internal` must print exactly eight lines that start with `big.e2e.internal IN TXT "` and end in `-- link: plexd0`. The eight records take more than 1232 bytes, the most plexd sends over UDP, so plexd sends the UDP answer with TC set and systemd-resolved asks again over TCP. The eight lines alone do not prove that repeat, because systemd-resolved 255 also accepts an untruncated UDP reply larger than the 1472 bytes it offers. The query therefore runs with the container's systemd-resolved at log level debug, set with `resolvectl log-level debug` and put back afterwards, and with its cache flushed, and `journalctl -u systemd-resolved` since the query must hold `Reply truncated, retrying via TCP.`

   5b. **Forwarding.** The mock's DNS stub on port 53 answers every `A` query with `198.51.100.53` and a name whose first label is `nx` with `NXDOMAIN`. Each change splices `.dns.forwarding` into the live snapshot the way step 5 splices its block, posts it to `POST /test/configure-state`, and lands with a pull the heartbeat asks for, so each wait for the link's domains polls every 3 seconds for up to 90 seconds. The journal lines the step checks are those of the running process (`plexd[<MainPID>]:`).

   1. **Forward zones.** It sets the forward zones `dead.e2e.test` with the resolver `192.0.2.1`, a TEST-NET-1 address that never answers, and `fwd.e2e.test` with the mock's address, and no catch-all. `resolvectl domain plexd0` must list exactly step 5's domains plus `~dead.e2e.test` and `~fwd.e2e.test`, and `resolvectl status plexd0` must still show `-DefaultRoute`. `host.fwd.e2e.test` must then answer `198.51.100.53` on `plexd0`, and `nx.fwd.e2e.test` must fail with `not found`.
   2. **A dead resolver.** `resolvectl query host.dead.e2e.test` runs in the background. A second later the step runs `resolvectl flush-caches`, and `db-1.app.e2e.internal` must answer `10.99.0.2` on `plexd0` within 2 seconds, measured around the `docker exec`, while the background query still runs. The background query must then fail with `server or network returned error SERVFAIL`. plexd gives the resolvers of a forwarded query 4 seconds in total, below the 5 seconds systemd-resolved waits for a server, and answers `SERVFAIL` after them. systemd-resolved asks again after a `SERVFAIL`, first with the same EDNS features and after a second `SERVFAIL` with fewer, so the background query takes three such rounds. The journal must hold `mesh dns resolver does not answer` with `resolver=192.0.2.1` and `zone=dead.e2e.test`.
   3. **Catch-all.** It adds the catch-all with the mock's address. `resolvectl domain plexd0` must list `~.` next to the domains of check 1, and `resolvectl status plexd0` must show `+DefaultRoute`. After `resolvectl flush-caches`, `plexd-e2e-mockapi.plexd-systemd-e2e` must answer the stub's `198.51.100.53` on `plexd0`, not the address step 4 checks, and `db-1.app.e2e.internal` must still answer `10.99.0.2` on `plexd0`. The journal must hold `mesh dns registered with systemd-resolved` with `interface=plexd0` and `default_route=true`.
   4. **No member.** It counts the `dns block carries no forwarding member, keeping the forwarding held` lines, removes the `forwarding` member from the block, and requires the served block to lack it. It reads a `state_count` baseline after the splice, whose own `GET` the count includes, so every pull past the baseline serves the block without the member. It polls `state_count` every 2 seconds for up to 90 seconds until two such pulls have come, and waits 2 more seconds for plexd to handle the second. `resolvectl domain plexd0` must be unchanged, `~.` included, and the journal must hold exactly one more `keeping the forwarding held` line.
   5. **Two empty lists.** It sets both lists empty. `resolvectl domain plexd0` must list exactly step 5's domains, and `resolvectl status plexd0` must show `-DefaultRoute`. After `resolvectl flush-caches`, `plexd-e2e-mockapi.plexd-systemd-e2e` must answer the address step 4 checks without naming `plexd0`, and `host.fwd.e2e.test` must fail. The step leaves the block this way, so step 6 and the phases after it find step 5's registration.
6. **A paused control plane.** It runs `docker pause plexd-e2e-mockapi` for 20 seconds. After 10 seconds it runs `resolvectl flush-caches` in the container. `db-1.app.e2e.internal` must then answer `10.99.0.2` and `db.e2e.internal` must answer `192.0.2.20`, each on `plexd0` with the line `-- Data from: network`, so the answers came from plexd and not from systemd-resolved's cache. After `docker unpause` it waits 2 seconds, so a request plexd sent into the paused mock and that completes once it runs again is not counted, reads `heartbeat_count` and `state_count`, and polls for up to 60 seconds until both have grown: plexd sent a heartbeat and the pull its `reconcile: true` answer asks for. While the mock is paused, `MOCK_PAUSED` is set, and `fail` and the `EXIT` trap both run `docker unpause` first.
7. **A moved mesh address.** `POST /test/readdress` moves the node from `10.99.0.1` to `10.99.0.9` under the tag `dns-move`, and then back under the tag `dns-move-back`. Each move must answer `200` with the new `mesh_ip` and the old `previous_mesh_ip` (see [the mock's route](mock-api-server.md#post-test-readdress)), and a `node_state_updated` event whose id carries the tag makes plexd pull now, as in phase 18. For each move the step polls every 2 seconds for up to 60 seconds until three facts hold together: the running process (`plexd[<MainPID>]:`) logged `mesh address changed from state pull` with the move's `previous_mesh_ip` and `mesh_ip`, `resolvectl status plexd0` exits 0 with a `DNS Servers:` line that is exactly `<new address>:5354`, and its `Current Scopes:` line holds the word `DNS`. On the timeout it prints the status output and fails with `[<tag>] 60s after the nudge`, the journal fact, the listed servers and the scopes. It then runs `resolvectl flush-caches`: `node-1.app.e2e.internal` must answer the new address on `plexd0`, because the mock serves the node's own host entry at its current address, and `db-1.app.e2e.internal` must answer `10.99.0.2` on `plexd0`. systemd-resolved keeps a link's addresses without their prefix length, so the link keeps its scope only because plexd ends the replace by announcing the new address (see [Replacing the address on each platform](../networking/wireguard.md#replacing-the-address-on-each-platform)). The check lives in this phase and not in phase 18, whose moves come after phase 15 appended `dns: {enabled: false}` to the config for good: from then on `plexd0` has no DNS server, and `Current Scopes` reads `none` whatever plexd does. The move back leaves the address, the registration `10.99.0.1:5354` and `identity.json` as phases 14 to 23 expect them.

### 14. Start after a reboot

A reboot empties `/run`, which takes `/run/plexd` with it. The phase stops plexd, removes `/run/plexd` and starts plexd again, then waits up to 30 s for `/var/run/plexd/api.sock` and expects `systemctl is-active plexd` to print `active`. Every `ReadWritePaths` entry of the unit is optional, so systemd skips the missing directory instead of failing with `226/NAMESPACE`, and plexd recreates it for the node API socket.

The stop also takes the mesh DNS registration with it. Right after `systemctl stop plexd`, `resolvectl query db-1.app.e2e.internal` must fail without naming `10.99.0.2` or `plexd0`, `resolvectl domain` must list no domain that contains `e2e.internal`, and the journal of the stopped process must hold `mesh dns registration reverted` with `interface=plexd0`. These checks sit here and not in the shutdown phase because the opt-out phase leaves nothing registered for the final stop to remove. After the start, the phase polls `db-1.app.e2e.internal` every second until it answers `10.99.0.2` on `plexd0` again, and fails if that takes more than 30 seconds from the phase's start, the stop included. The first pull of the new process serves the block step 5 of the mesh DNS phase configured.

### 15. Mesh DNS opt-out

The phase reads `/etc/plexd/config.yaml`, fails if a line already starts with `dns:`, appends `dns: {enabled: false}` as a block, and runs `systemctl restart plexd`. The journal of the new process must hold `mesh dns disabled by dns.enabled` within 30 seconds, and must not hold `mesh dns listening`. The phase then waits for `state_count` to grow past its value after the restart, for up to 60 seconds from the restart, so a pull carrying the `dns` block reached the new process. `resolvectl status plexd0` must then exit 0 and show no DNS server, and `resolvectl domain plexd0` must list no domain. The restart's stop reverted the registration of the run before, and a disabled resolver registers nothing.

### 16. Public ingress on a bridge

The phase turns the node into a bridge that serves the `bridge.ingress` block of its state pull (see [Public Ingress](../bridge/public-ingress.md) and [ACME & SNI Routing](../bridge/acme-sni.md)). No other e2e suite runs bridge mode: the Docker suite's plexd container cannot write the forwarding sysctl without `--privileged`.

1. **Target.** It builds `test/e2e/meshpeer/Dockerfile` as `plexd-ingress-target:e2e` and starts it as `plexd-e2e-ingress-target` on `plexd-systemd-e2e`. Inside it, `openssl req` creates self-signed certificates for `a.ingress.e2e.test`, `b.ingress.e2e.test` and `wild.ingress.e2e.test`, three `openssl s_server -4 -www` instances serve them on 9441, 9442 and 9443, and a loop of `printf 'plexd-e2e-banner\n' | nc -N -l 9022` writes the banner to each client first. Nothing listens on 9023 until step 20 starts a second banner server there. `socat -T 5 UDP4-RECVFROM:9053,fork,reuseaddr EXEC:/bin/cat` echoes UDP datagrams on 9053: it hands each datagram to a child of its own, whose `cat` writes it back to the sender, so every datagram of every sender is answered, where `busybox nc -lk -u -e` answers only the first. `-T 5` ends a child after 5 seconds without a datagram. `socat TCP4-LISTEN:<port>,fork,reuseaddr EXEC:"/usr/local/bin/http-target.sh <name>"` runs `http-target.sh`, which the image copies from `test/e2e/meshpeer/` to `/usr/local/bin/`, for each connection, on 9081 with the name `api` and on 9082 with `web`: the script reads one request head up to the empty line and answers `200` with `Content-Type: text/plain` and `Connection: close`, and a body whose first line is `target=<name>`, followed by the request line and every header line it read. `openssl req` also creates the two versions of the terminate rule's certificate: self-signed EC P-256 certificates for one day with the subjects `/O=v1/CN=t.ingress.e2e.test` and `/O=v2/CN=t.ingress.e2e.test` and the subject alternative name `DNS:t.ingress.e2e.test`, and the certificate of step 19, one like them with the subject `/CN=h.ingress.e2e.test` and the subject alternative names `DNS:h.ingress.e2e.test` and `DNS:o.ingress.e2e.test`. A second `docker exec` creates the CAs and client certificates of step 21. The phase waits up to 10 seconds until `ss -ltn` shows all six TCP ports, and up to 10 seconds more until `ss -lun` shows `0.0.0.0:9053`.
2. **Pebble.** It starts `ghcr.io/letsencrypt/pebble:2.10.3`, pinned by digest, as `plexd-e2e-pebble` on `plexd-systemd-e2e` with the network alias `pebble`, `--add-host acme.ingress.e2e.test:<bridge>`, `--add-host relay.ingress.e2e.test:<bridge>`, `PEBBLE_VA_NOSLEEP=1` and `PEBBLE_WFE_NONCEREJECT=0`, and passes `-config /test/config/plexd-e2e.json`, where `test/e2e/systemd/pebble-config.json` is mounted read-only. That file is Pebble's default `test/config/pebble-config.json` with `"tlsPort": 443`, the port its validator dials for TLS-ALPN-01. The validator resolves `acme.ingress.e2e.test` through the `/etc/hosts` of its container, which `--add-host` points at the bridge. `--add-host` writes that file when the container is created, so it also names `relay.ingress.e2e.test`, the relay host of phase 17, which no ingress rule claims. Pebble's listener certificate names `localhost` and `pebble`, so plexd reaches the directory as `https://pebble:14000/dir`. `PEBBLE_VA_NOSLEEP=1` drops the random wait before each validation, and `PEBBLE_WFE_NONCEREJECT=0` stops Pebble from rejecting valid nonces.
3. **Test CA.** It streams `/test/certs/pebble.minica.pem` from the Pebble container into `/etc/plexd/` of the systemd container (`docker cp <pebble>:<file> - | docker cp - <systemd>:/etc/plexd/`, with no file on the host), fails if `/etc/plexd/environment` already exists, and writes `SSL_CERT_FILE=/etc/plexd/pebble.minica.pem` into it. The shipped unit reads that file through `EnvironmentFile=-/etc/plexd/environment` at each start, so the phase writes no drop-in and runs no `systemctl daemon-reload`. The CA stays out of the system trust store, as Pebble's README asks. `curl -sSf --cacert /etc/plexd/pebble.minica.pem https://pebble:14000/dir` in the systemd container must then print the directory within 30 seconds, which proves the name and the trust.
4. **Secret.** It reads each version's certificate and key with `docker exec … cat` into one PEM document, the certificate first, and posts version 1 as the named Secret `tls-term` to `POST /test/configure-secrets` (`{"secrets": [{"name": "tls-term", "version": 1, "value": <pem>}]}`, see [the mock API server](mock-api-server.md)), which must answer `204`. Each later post replaces that set, so the mock serves one version of `tls-term` at a time.
5. **Rules.** `configure_ingress <tag> <rules-json> [acme-json] [secrets-json]` reads the live snapshot, sets `.bridge` to `{relay: null, user_access: null, ingress: {enabled: <enabled>, rules: <rules>}, site_to_site: null, desktop_relay: <the live desktop_relay or null>}`, or `ingress: null` for the rules `null`, writes into every other block the `enabled` of the shell variable `INGRESS_BLOCK_ENABLED`, which defaults to `true`, adds `acme-json` as `ingress.acme` when it is given and not empty, and replaces the snapshot's `.secrets` with `secrets-json` when it is given; without it the live inventory is kept. It posts the result to `POST /test/configure-state` and injects a `node_state_updated` event, the way `configure_sessions` configures its block. `ingress_rule` renders one rule and takes a Secret name as an optional seventh argument, which becomes `certificate_secret_name`, a target address as an optional eighth, in place of the target container's, and a protocol as an optional ninth, `tcp` unless given. It renders `protocol` on every rule, as the control plane sends it, and names the rule's one target twice, as the control plane sends a rule: as the one entry of `targets`, with the node `...a0b2`, the target's address and the target port, and in `target_node_id`, `target_address` and `target_port`. With `INGRESS_RULE_LEGACY=1` it renders the three members alone, as a control plane that predates `targets` sends a rule. `ingress_rules` sets it for `plain` alone, so the phase serves a rule of either shape. Every rule targets the target container's address, carries `protocol` `tcp`, and the rules are listed in slug order, as the control plane lists them:

   | Slug | Listen port | Mode | SNI host | Target port | Secret |
   | --- | --- | --- | --- | --- | --- |
   | `plain` | 7022 | `passthrough` | none | 9022 | none |
   | `tls-a` | 443 | `passthrough` | `a.ingress.e2e.test` | 9441 | none |
   | `tls-acme` | 443 | `acme` | `acme.ingress.e2e.test` | 9022 | none |
   | `tls-b` | 443 | `passthrough` | `b.ingress.e2e.test` | 9442 | none |
   | `tls-term` | 443 | `terminate` | `t.ingress.e2e.test` | 9022 | `tls-term` |
   | `tls-wild` | 443 | `passthrough` | `*.apps.ingress.e2e.test` | 9443 | none |

   The first block carries `"acme": {"directory_url": "https://pebble:14000/dir"}` and the inventory `[{"name": "tls-term", "version": 1}]`. `tls-term` and `tls-acme` end TLS at the bridge and forward the plaintext to the banner server on 9022.
6. **Port floor.** It writes `1024` to `/proc/sys/net/ipv4/ip_unprivileged_port_start` in the systemd container and reads it back. Docker sets that floor to `0` in a container, which would hide a unit without `CAP_NET_BIND_SERVICE`.
7. **Bridge mode.** Before it appends the bridge block, it reads `ingress_status_count` from `GET /test/assertions` and requires 0: until then the node ran outside bridge mode and sent no ingress status report. It fails if `/etc/plexd/config.yaml` already has a line that starts with `mode:` or `bridge:`, appends the block below, which carries no `ingress_enabled` line, so public ingress runs on its default, and accepts Pebble's directory alone, and runs `systemctl restart plexd`. That is the phase's only restart before its last step: Pebble, the test CA and the environment file are in place before it.
8. **Listeners.** Within 60 seconds the journal of the new process (`plexd[<MainPID>]:`) must hold `ingress listener opened` for `listen_port=443` and for `listen_port=7022`, exactly once each, `ingress manager started`, and `ingress certificate loaded` with `secret=tls-term` and `version=1`. The new process must log no `ingress rule not served` line: every rule of the block, the terminate and the acme rule included, is served. The port floor must still read `1024`. After the listeners are up, within 60 seconds the last report that `GET /test/last-request/ingress-status` returns must read `state` `enabled` with an entry of `listener` `listening` for each of the six ids `...a1f1` to `...a1f6`; `plain` (`...a1f1`) must read `certificate` `not_required` and `dial` `none` without a `dial_age_seconds` or a `targets` key, each of the five other rules must carry `targets` with one entry that names the node `...a0b2` and reads `dial` `none`, and `tls-term` (`...a1f4`) must read `certificate` `ready`. The journal of the process must hold `ingress status: reported` with `state=enabled`, and `ingress_status_count` from `GET /test/assertions` must be at least 1. This check and every later check of a report poll `GET /test/last-request/ingress-status` with `jq -e` every 2 seconds for up to 60 seconds (`wait_ingress_report`).
9. **Termination.** From the target container, `timeout 10 openssl s_client -connect <bridge>:443 -servername t.ingress.e2e.test -ign_eof </dev/null` prints the handshake and then the plaintext the target wrote through the session; the banner server closes after writing, which ends the session. The certificate in that output, read with `openssl x509 -noout -subject`, must have the subject `O=v1, CN=t.ingress.e2e.test`, and the output must hold `plexd-e2e-banner`. The session caused the bridge's first dial for `tls-term`, so its entry must then read `dial` `succeeded` with a numeric `dial_age_seconds`.
10. **Rotation.** It posts version 2 and serves the same block with the inventory `[{"name": "tls-term", "version": 2}]`, so only the inventory of the pull changes, and polls for up to 60 seconds until a handshake with `t.ingress.e2e.test` shows the subject with `O=v2`.
11. **A version that does not load.** It posts version 3 with the value `not a certificate` and lists it. Within 60 seconds the journal must hold `ingress certificate not loaded` with `secret=tls-term`, `version=3`, `reason=certificate_invalid` and `serving_version=2`, and a handshake must then still show `O=v2`.
12. **An unlisted Secret.** It serves the inventory `[]` and polls for up to 60 seconds until the journal holds `ingress certificate dropped` with `secret=tls-term` and `reason=certificate_secret_not_listed` and a handshake with `t.ingress.e2e.test` yields no certificate. The entry of `tls-term` must then read `certificate` `not_ready` with `certificate_reason` `certificate_secret_not_listed`.
13. **ACME.** Within 120 seconds of the restart the journal must hold `ingress certificate obtained` with `sni_host=acme.ingress.e2e.test`: plexd obtained the certificate ahead of the first client, and Pebble validated the name over TLS-ALPN-01 on port 443 of the bridge. A session with `-servername acme.ingress.e2e.test`, run as in step 9, must show an issuer that contains `Pebble Intermediate CA` (`openssl x509 -noout -issuer`; Pebble's leaf certificates carry no subject CN), and its output must hold `plexd-e2e-banner`. `/var/lib/plexd/acme` in the systemd container, `<data_dir>/acme`, where `bridge.acme_cache_dir` points when it is not set, must hold the files `acme_account+key` and `acme.ingress.e2e.test`. The entry of `tls-acme` (`...a1f6`) must read `certificate` `ready`.
14. **A directory outside the bound.** It serves the block with `"acme": {"directory_url": "https://other.invalid/dir"}`. Within 60 seconds the journal must hold `ingress rule not served` with `slug=tls-acme` and `reason=acme_directory_not_allowed`, and the entry of `tls-acme` must read `certificate` `not_ready` with `certificate_reason` `acme_directory_not_allowed`.
15. **Routing.** `openssl s_client -connect <bridge>:443 -servername <name>` piped into `openssl x509 -noout -subject` must print the certificate of `a.ingress.e2e.test` for `a.ingress.e2e.test`, of `b.ingress.e2e.test` for `b.ingress.e2e.test`, and of `wild.ingress.e2e.test` for `x.apps.ingress.e2e.test`. The names `none.ingress.e2e.test` and `x.y.apps.ingress.e2e.test`, and a handshake with `-noservername`, must print no certificate. `nc -w 5 <bridge> 7022 </dev/null` must print `plexd-e2e-banner`: the bridge forwards the plain port without reading.
16. **A changed rule.** It serves `tls-b` with target port 9441, names Pebble's directory again and keeps the inventory `[]`, and polls for up to 60 seconds until `b.ingress.e2e.test` receives the certificate of `a.ingress.e2e.test`. The journal must still hold one `ingress listener opened` line for 443: the table of the port changes without a second bind.
17. **A dial that the policy blocks.** It serves the rules of step 16 and the rule `mesh` (`...a1f7`, port 7023, `passthrough`, no host), whose target is `10.99.0.2:9022`, the mesh address of the fixture's first peer, which no node answers for. The mock registers the node as `10.99.0.1` with `domain_mesh_cidr` `10.99.0.0/24`, so the kernel sends the dial through `plexd0` from the mesh address, where the policy applies. It waits for `ingress listener opened` with `listen_port=7023`, then runs `timeout 30 nc -w 15 <bridge> 7023 </dev/null` in the target container, which returns when the bridge closes the connection, at the latest after `bridge.ingress_dial_timeout` (10 s). The fixture's policy allows `10.99.0.0/24` to itself, so the entry of `mesh` must read `dial` `failed` with a `dial_reason` other than `policy_denied`; the step prints the reason. It then reads the live policy block, and serves one of a new revision whose only rule is the fixture's TCP 443 rule, with a fingerprint computed in the target container as the Docker suite's `serve_policy` computes one (`configure_policy` splices `.policy` and nudges plexd into a pull). Within 60 seconds the journal must hold `policy ruleset applied` with that `revision_id`. A second connection must then make the entry read `dial_reason` `policy_denied`, and the journal must hold `bridge: ingress: dial target failed` with `rule_id` of `mesh` and `reason=policy_denied`. The step serves the fixture's policy again and waits for another `policy ruleset applied` with its `revision_id`.
18. **A udp rule.** It serves the rules of step 16 and two `udp` rules, `passthrough` without a host: `udp-echo` (`...a1f8`, port 7022, the port number of the `tcp` rule `plain`, target port 9053 of the target container) and `udp-mesh` (`...a1f9`, port 7023, target `10.99.0.2:9053`). The block leaves `mesh` out. Within 60 seconds the journal must hold `ingress listener opened` with `protocol=udp` for `listen_port=7022` and for `listen_port=7023`. `printf plexd-e2e-udp | nc -u -w 2 <bridge> 7022` in the target container must then print `plexd-e2e-udp`. Each probe sends from a new source port and so opens a flow of its own, and UDP promises no delivery, so the step repeats the probe, 2 seconds apart, for up to 60 seconds and prints how many probes it took. `nc -w 5 <bridge> 7022 </dev/null` must still print `plexd-e2e-banner`: the `tcp` rule on the same port number keeps its listener. The entry of `udp-echo` must read `listener` `listening`, `certificate` `not_required` and `dial` `succeeded`. After one datagram to 7023 under the fixture's policy, the entry of `udp-mesh` must read a recorded `dial` that is not `failed` with `policy_denied`; the step prints it. The step then serves the policy of step 17 again, whose only rule allows TCP 443, and waits for a second `policy ruleset applied` with its `revision_id`. After three datagrams to 7023 the entry of `udp-mesh` must read `dial` `failed` with `dial_reason` `policy_denied`, and the journal must hold exactly one `bridge: ingress: dial target failed` with `rule_id` of `udp-mesh`, `protocol=udp` and `reason=policy_denied`: the kernel refuses each send, and the bridge logs the failure once per change of the rule's dial, not once per datagram. The step serves the fixture's policy again and waits for another `policy ruleset applied` with its `revision_id`.
19. **Request routing.** It reads the certificate of `h.ingress.e2e.test` and its key with `docker exec … cat` into one PEM document and serves it as version 1 of the Secret `tls-http` with `configure_named_secret <tag> <name> <version> <value>`, which posts to `POST /test/configure-secrets` and which `configure_term_secret` calls with `tls-term`. The post replaces the mock's whole set of named Secrets, and the step lists `tls-http` alone (`[{"name": "tls-http", "version": 1}]`), so `tls-term` stays `not_ready`. The block carries Pebble's directory and the rules of step 18 with five `terminate` rules on port 443 that name `tls-http` and carry `conditions`, all in slug order:

   | Slug | Id | SNI host | Target port | Conditions | `strip_path_prefix` |
   | --- | --- | --- | --- | --- | --- |
   | `http-api` | `...a1fa` | `h.ingress.e2e.test` | 9081 | `path_prefix` `/api` | `true` |
   | `http-beta` | `...a1fb` | `h.ingress.e2e.test` | 9082 | `path_prefix` `/api`, header `x-beta` with the value `1` | absent |
   | `http-down` | `...a1fc` | `h.ingress.e2e.test` | 9099, where nothing listens | `path_prefix` `/down` | absent |
   | `http-only` | `...a1fd` | `o.ingress.e2e.test` | 9081 | `path_prefix` `/only` | absent |
   | `http-web` | `...a1fe` | `h.ingress.e2e.test` | 9082 | `path_prefix` `/` | absent |

   Every probe runs `timeout 10 curl -sS -k --resolve <host>:443:<bridge> https://<host><path>` in the target container (`ingress_curl`), and `target_reply` splits a body into its first line, `target=<name>`, and its second, the request line the server read. The step polls `https://h.ingress.e2e.test/api/users?x=1` every 2 seconds for up to 60 seconds until the body reads `target=api`, which shows that plexd pulled the block, loaded the certificate of `tls-http` and routes the host's requests. The server must have read the request line `GET /users?x=1 HTTP/1.1` and the header lines `X-Forwarded-Prefix: /api`, `X-Forwarded-Proto: https`, `X-Forwarded-For: <target container's address>`, `X-Forwarded-Host: h.ingress.e2e.test` and `Host: h.ingress.e2e.test`: `http-api` strips its prefix and keeps the query, the client is the target container itself, and Go's HTTP/1.1 client writes each header name in canonical case. `/apix` must read `target=web` with a request line that starts `GET /apix `, since `/apix` does not match `/api`, and `/api/users` with `-H 'x-beta: 1'` must read `target=web` with one that starts `GET /api/users `, since `http-beta` has more headers than `http-api`; neither strips. `/` with `--http2` and `-w '\n%{http_version}'` must report version `2` while the request line the server read ends in `HTTP/1.1`, and `/` with `--http1.1` must report `1.1`. `expect_ingress_status` reads `%{http_code}`, and the bridge must answer by itself `404` for `https://o.ingress.e2e.test/other`, `502` for `/down`, `400` for `/api/../x` with `--path-as-is`, and `421` for `/api/users` with `-H 'Host: other.ingress.e2e.test'`. The last report must then read `listener` `listening` and `certificate` `ready` for the five rules, `dial` `succeeded` for `http-api` and `http-web`, `dial` `none` for `http-only`, whose `404` dialled nothing, and `dial` `failed` with `dial_reason` `refused` for `http-down`. The journal holds `ingress rule not served` lines of other rules from the steps before, so the step counts the lines per `rule_id`, over every process, and requires none for any of the five.
20. **Several targets.** It serves the rules of step 19 with two rules of two targets each, with Pebble's directory and the inventory `[{"name": "tls-http", "version": 1}]`: `pool` (`...a1ff`, port 7024, `passthrough`, no host) with the targets 9023 and then 9022 of the target container, and `http-pool` (`...a1d1`, port 443, `terminate`, `h.ingress.e2e.test`, the Secret `tls-http`, `conditions` with `path_prefix` `/pool`) with 9081 and then 9082. `ingress_targets <port>...` renders a `targets` list with one entry per port, in the order given, each with the node `...a0b2` and the target container's address, and `jq` puts it into a rule that `ingress_rule` rendered with the first port, so the three deprecated members name the first target. Nothing listens on 9023 yet. The step waits up to 60 seconds for `ingress listener opened` with `listen_port=7024`, and then for a report in which both rules read `listener` `listening` and `dial` `none`, `http-pool` `certificate` `ready`, and each its two targets in list order with the node `...a0b2` and `dial` `none`. No client has reached either rule then, so the round robin of each starts at its first target. Three runs of `timeout 10 nc -w 5 <bridge> 7024 </dev/null` in the target container must each print `plexd-e2e-banner`: the first connection's dial to 9023 is refused and the bridge dials 9022 for the same connection, and the next two pass 9023 over, which is out for 30 seconds from its failed dial. The entry of `pool` must then read `dial` `succeeded`, its target on 9023 `dial` `failed` with `dial_reason` `refused`, and its target on 9022 `dial` `succeeded`. The step waits up to 60 seconds for a `bridge: ingress: dial target failed` line with `slug=pool` and then requires exactly one, which names `target=<target container's address>:9023` and `reason=refused`. It then starts `while true; do printf 'plexd-e2e-banner-b\n' | nc -N -l 9023; done` in the target container, waits up to 10 seconds until `ss -ltn` shows `0.0.0.0:9023`, and opens a connection to 7024 every 2 seconds, for up to 60 seconds, until one prints `plexd-e2e-banner-b`; it prints how many connections that took. Until the hold-out ends a connection goes to 9022, and the first connection after it dials 9023 again. The entry of `pool` must then read `dial` `succeeded` with both targets `succeeded`. Four requests for `https://h.ingress.e2e.test/pool/x` (`ingress_curl`) must then read `target=api`, `target=web`, `target=api` and `target=web`: `http-pool` wins over `http-web` by its longer prefix, received no request before the four, and gives each request the target after the one the request before went to. The entry of `http-pool` must then read `dial` `succeeded` with both targets `succeeded`.
21. **Client certificates.** The certificates come from a second `docker exec` of step 1, each made by `openssl req -x509` with an EC P-256 key and valid for one day: the CA `CN=plexd-e2e-client-ca` (`/srv/ingress/client-ca.pem`) with `basicConstraints` `critical,CA:TRUE` and `keyUsage` `critical,keyCertSign`, the leaf `CN=plexd-e2e-client` (`/srv/ingress/client.pem`, `/srv/ingress/client.key`) that the CA signs through `-CA` and `-CAkey`, with `basicConstraints` `critical,CA:FALSE`, `keyUsage` `critical,digitalSignature` and `extendedKeyUsage` `clientAuth`, and a second CA `CN=plexd-e2e-stranger-ca` with the leaf `CN=plexd-e2e-stranger` (`/srv/ingress/stranger.pem`, `/srv/ingress/stranger.key`), made alike. The step reads the SHA-256 of the client leaf's DER in the target container with `openssl x509 -outform DER | openssl dgst -sha256 -r` and keeps the 64 hex digits. It serves the rules of step 20, with Pebble's directory and the inventory `[{"name": "tls-http", "version": 1}]`, with `client_auth` on `tls-acme` and on `http-only`, whose `ca_bundle` is the text of `/srv/ingress/client-ca.pem`: `client_auth_rules <bundles-json>` gives each rule whose slug is a key of that object the `client_auth` `{"ca_bundle": <value>}`. The block adds no rule. The last report must then read `listener` `listening`, `certificate` `ready` and `client_auth_enforced` `true` without `client_refusals` for both rules, and no other entry may carry `client_auth_enforced`. `ingress_session <server name> [<s_client option>...]` passes its options to `openssl s_client` after the others: the session with `acme.ingress.e2e.test` and `-cert /srv/ingress/client.pem -key /srv/ingress/client.key` must read `plexd-e2e-banner`, and a session without a certificate and one with the stranger's must read no banner, since the bridge asks for a certificate in the handshake and refuses either client before it dials. `ingress_curl o.ingress.e2e.test /only --cert /srv/ingress/client.pem --key /srv/ingress/client.key` must read `target=api` and, as its only line that starts with `X-Forwarded-Client-Cert:`, the line `X-Forwarded-Client-Cert: Hash=<the 64 hex digits>;Subject="CN=plexd-e2e-client"`, also with `-H 'X-Forwarded-Client-Cert: forged'`, since the bridge drops every `X-Forwarded-*` field the client sent. The request without a certificate must read no line that starts with `target=`. A refusal sends no report by itself and rides the next repeat, so within 60 seconds the last report must read under `client_refusals` the reasons `no_certificate` and `unknown_authority` for `tls-acme` and `no_certificate` alone for `http-only`, each with an `age_seconds` from 0 to 120, and the journal must still hold one `ingress listener opened` line for 443. The step then serves `http-only` with the `ca_bundle` `not a certificate`, which holds no PEM block. Its entry must read `listener` `listening`, `certificate` `not_ready` with `certificate_reason` `client_ca_invalid` and `client_auth_enforced` `true`, and no `client_refusals`, which the changed bundle cleared. The request with the client's certificate must read no `target=` line, since the bridge closes the connection before the handshake, and within 60 seconds the journal must hold `ingress rule not served` with `slug=http-only` and `reason=client_ca_invalid`. Last it serves the rules of step 20 as that step served them, so the later steps start from the rules they expect: both rules must read `listening` and `ready`, no entry may carry `client_auth_enforced` or `client_refusals`, a session with `acme.ingress.e2e.test` without a certificate must read `plexd-e2e-banner` again, `https://o.ingress.e2e.test/only` without a certificate must read `target=api` and no `X-Forwarded-Client-Cert` line, and the journal must still hold one `ingress listener opened` line for 443. The journal runs at Info, so the step reads no `ingress client refused` line, which plexd logs at Debug.
22. **A removed block.** It serves `"ingress": null` and polls for up to 60 seconds until `nc -z` to 443 and to 7022 of the bridge are refused. The journal must hold `ingress listener closed` with `protocol=tcp` for both ports, and within 60 seconds `ingress listener closed` with `protocol=udp` for `listen_port=7022` and for `listen_port=7023`. A datagram `plexd-e2e-udp` to UDP port 7022 must then read nothing back. The last report must then read exactly `{"state":"enabled"}`. The step records `ingress_status_count` once that report arrived, and within 60 seconds the count must exceed it: no rule changes after it, and the suite sets no heartbeat interval, so the rise shows the reporter's repeat on the default of 30 seconds.
23. **A block that does not enable ingress.** It serves the rules again and waits up to 60 seconds until ports 443 and 7022 of the bridge accept. It then serves the same rules with `INGRESS_BLOCK_ENABLED=false`, so the block carries `"enabled": false`. Within 60 seconds `nc -z` to 443 and to 7022 must be refused, and the journal must hold the Warn `ingress: the state pull carries rules but does not enable public ingress, closing every listener`.
24. **Opted out.** It serves the rules with `enabled` true again and waits until 443 and 7022 accept. It then appends the line `  ingress_enabled: false` to `/etc/plexd/config.yaml`, where it joins the bridge block, the file's last block, and runs `systemctl restart plexd`. Within 60 seconds the journal of the new process must hold `ingress status: reported` with `state=opted_out`, `GET /test/last-request/ingress-status` must return `{"state":"opted_out"}`, and the journal must hold the Warn `ingress: the control plane enables public ingress, but bridge.ingress_enabled is false`, which shows that the new process pulled the enabled block. After that Warn, `nc -z` to 443 and to 7022 must be refused. The journal of that process must hold exactly one `public ingress: opted out by bridge.ingress_enabled, no ingress rule is served, the desktop relay may open its TLS port` with `tls_port=443`, since the config sets no `bridge.desktop_relay_enabled` and the [desktop relay](../bridge/desktop-relay.md) stays on. It must also hold `bridge subsystem initialized` with `ingress=false`, and neither `ingress manager started` nor `ingress listener opened`.

The phase ends by requiring that the journals of both processes hold no `ingress status: send failed` line, so the mock refused no report. The mock stores a report before it checks it, so the reports the steps read from `GET /test/last-request/ingress-status` do not show this.

The block phase 16 appends:

```yaml
mode: bridge
bridge:
  enabled: true
  access_interface: eth0
  access_subnets: ["198.18.100.0/24"]
  enable_nat: false
  acme_directory_urls: ["https://pebble:14000/dir"]
```

Step 24 appends `  ingress_enabled: false` to it. Step 3 of phase 17 removes that line again, and step 5 of phase 17 appends `  ingress_enabled: false` and `  desktop_relay_enabled: false`. Step 11 of phase 18 appends `  user_access_enabled: false` and `  user_access_listen_port: 51822`, and step 10 of phase 19 appends `  site_to_site_enabled: false` and `  site_to_site_listen_port: 51823`.

### 17. Desktop relay on a bridge

The phase serves the [desktop relay](../bridge/desktop-relay.md) on the bridge of phase 16, which opts out of public ingress and sets no `bridge.desktop_relay_enabled`, so the relay runs on its default: TURN over UDP on port 3478 from the start, and over TLS on port 443 under the host of a `bridge.desktop_relay` block its pull carries (see [Data Flow](../bridge/desktop-relay.md#data-flow)). The mock's `turnprobe` plays the viewer, and a mesh peer is the target of every allocation. From the end of the setup to step 6 the snapshot serves `policy` `null`, so plexd's mesh firewall holds its default deny alone, and only the pinhole the bridge opens for an allocation lets the relayed leg through (see [Pinholes on the Bridge](../bridge/desktop-relay.md#pinholes-on-the-bridge)). The phase restarts plexd twice and ends with the bridge opted out of public ingress and of the desktop relay. Its failure messages carry the tag of the check in brackets, such as `[pinhole]`.

**Setup.** It starts `plexd-e2e-relay-peer` from the image phase 16 built, with `--cap-add NET_ADMIN` and `--init`, on `plexd-systemd-e2e`. Two helpers are defined here and serve the later phases. `bridge_netns <command>...` runs the command in a container of that image with `--network container:plexd-e2e-systemd` and `NET_ADMIN`. `sh -euc "${MESH_SETUP}" sh <plexd's public key> <fixture peer id> <plexd's mesh address> <own mesh address> <plexd0's endpoint>` makes a container of the image a mesh node with the recipe of the Docker suite's policy phase: its `wg0` gets a key of its own, listen port 51820, the own address as a `/24`, and plexd as its one peer with the edge PSK the mock derives for the fixture peer, the endpoint, plexd's mesh address as a `/32` of allowed IPs and a keepalive of 5 s, and the script prints the public key of `wg0` on its last line. The phase reads plexd's public key with `wg show plexd0 public-key` through `bridge_netns`, and `MESH_SETUP` makes the relay peer the fixture's peer `...a0b1` at `10.99.0.2`, with the bridge's address and port 51820 as endpoint. The peer runs a UDP echo, `socat -T 5 UDP4-RECVFROM:7311,fork,reuseaddr EXEC:/bin/cat`, and a UDP sink, `socat -u UDP4-RECV:7312 OPEN:/dev/null`, whose silence keeps an allocation alive, and `ss -lun` in the peer must list both within 10 seconds. The phase saves the peers of the live snapshot, its policy with the policy's `revision_id`, and the key it serves for `...a0b1`, and requires the unit's MainPID to be the process of step 24 of phase 16. One splice then gives peer `...a0b1` the relay peer's key and the endpoint `<relay peer's address>:51820`, drops its `endpoint_candidates` and `fallback_endpoint`, and serves `policy` `null`. Within 60 seconds the journal must hold `policy ruleset applied` with `revision_id=""` and `rules=0`, and within another 60 seconds `wg show wg0 latest-handshakes` in the peer must show a handshake with `plexd0`. Chain `plexd-mesh-output` must then name no `10.99.0.2`, and a datagram that `nc -u -w 2 10.99.0.2 7311` sends from another socket of the bridge, through `bridge_netns`, must read nothing back. That is the control of the pinhole check: the default deny drops it.

`relay_splice <tag> <jq-filter> <value-json>` applies the filter, which reads the value as `$v`, to the live snapshot, posts the result to `POST /test/configure-state` and injects a `node_state_updated` event with an id of its own on every call. `wait_relay_report <tag> <what> <jq-filter>` polls `GET /test/last-request/desktop-relay-status` with `jq -e` every 2 seconds, for 60 seconds unless `RELAY_REPORT_WAIT` sets another bound. `relay_wait_count <tag> <baseline> <what>` waits up to 40 seconds until the mock's `desktop_relay_status_count` exceeds the baseline and keeps the last report: a reporter whose state does not change sends its next report on the heartbeat interval of 30 seconds. `relay_credential <tag>` has the mock derive a credential with [`POST /test/desktop-relay-credential`](mock-api-server.md#post-test-desktop-relay-credential) for the bridge's node id, the target `...a0b1`, the session `...a0f9` and an expiry 10 minutes on. No line of the suite prints the credential. `relay_probe <transport> <expect> <peer>` runs [`/turnprobe`](mock-api-server.md#turnprobe) in the mock's container with `docker exec -i`, the username and the credential of the last `relay_credential` and `-timeout 15s`: over UDP to port 3478 of the bridge, or with `-transport tls` to port 443 under `-server-name relay.ingress.e2e.test` and `-ca /dev/stdin`, with Pebble's root on its stdin. A probe's check passes when turnprobe exits 0 and its line holds the texts the check names. A chain names `10.99.0.2` when `nft list chain inet plexd <chain>`, run through `bridge_netns`, lists the address as an operand or as an element of a set.

1. **The relay over UDP.** The journal of the process must hold `bridge subsystem initialized` with `ingress=false` and `desktop_relay=true`, and `desktop relay: serving over udp` with `udp_port=3478`: the bridge serves the relay without a configuration key. Within 60 seconds the last report must read exactly `{"state":"serving","udp_port":3478}` (see [Desktop Relay Status Report](../bridge/desktop-relay.md#desktop-relay-status-report)), and `ss -lun` through `bridge_netns` must list a socket on 3478. With a new credential, a probe with `-expect echo` toward `10.99.0.2:7311` must print `echo ok over udp: relayed address 10.99.0.1:<port>, peer 10.99.0.2:7311`, and within 10 seconds the journal must hold one more `desktop relay: allocation created` with `session_id=...a0f9`, `target_node_id=...a0b1`, `transport=udp` and a `relayed_address` on `10.99.0.1`. The relay allocates on the bridge's mesh address, and the allocation's pinhole lets the datagram through the default deny. A probe with `-expect permission-refused` toward `10.99.0.3:7311` must print `permission for 10.99.0.3 refused on relayed address 10.99.0.1:<port>` with `error 403`: the relay admits a peer only at the mesh address the last pull lists for the credential's target.
2. **The relay over TLS while ingress is opted out.** It reads Pebble's root with `curl --cacert /etc/plexd/pebble.minica.pem https://pebble:15000/roots/0` in the systemd container and serves `.bridge.desktop_relay` as `{"host": "relay.ingress.e2e.test", "acme": {"directory_url": "https://pebble:14000/dir"}}`. It reads the last report every second, for up to 120 seconds, until its `tls` reads `{"host": "relay.ingress.e2e.test", "port": 443, "state": "serving"}` beside `serving` on 3478. The mock keeps only the last report, so the step prints a `tls` of `certificate_not_ready` with `reason` `acme_not_issued` when its poll catches one, and does not require it. Within 30 seconds the journal must hold `desktop relay: certificate obtained` with the host, after a `desktop relay: tls host claimed` with the host and `tls_port=443`, and it must hold `ingress listener opened` with `listen_port=443`: the ingress manager opens 443 for the relay host alone (see [The Relay over TLS](../bridge/desktop-relay.md#the-relay-over-tls)). With the credential of step 1, a TLS probe toward the echo must print `echo ok over tls: relayed address 10.99.0.1:<port>, peer 10.99.0.2:7311`, and within 10 seconds the journal must hold one more `desktop relay: allocation created` with `transport=tls`.

   The pinhole check comes next. Every probe so far ended its allocation, so within 15 seconds `plexd-mesh-output` must name no `10.99.0.2`. A TLS probe toward the sink at `10.99.0.2:7312` with `-timeout 10s` then runs in the background. The sink answers nothing, so the probe's allocation lives until the probe gives up. Within 8 seconds of the probe's start `plexd-mesh-output` must name `10.99.0.2`, which no other rule names under the default deny. The probe must exit 1 with `no echo from 10.99.0.2:7312 through relayed address 10.99.0.1:<port>`, and within 15 seconds of its exit the chain must name the address no more, since the relay ends a TLS allocation when its connection closes. The probe runs over TLS because a UDP probe that gives up closes its socket before its Refresh of 0 leaves, so its allocation would live out its lifetime.

   Port 443 serves the relay host and no rule: `openssl s_client` under `a.ingress.e2e.test` in the target container must receive no certificate, and `nc -z` to 7022 must be refused. Within 60 seconds `ingress_status_count` must grow, and the ingress report that made it grow must read exactly `{"state":"opted_out"}`.
3. **A held UDP port.** The last line of `/etc/plexd/config.yaml` must be the `  ingress_enabled: false` of step 24 of phase 16, and the step removes it with `head -n -1`, so public ingress runs on its default again. It runs `systemctl reset-failed plexd`, which clears the unit's start counter, and `systemctl stop plexd`. It then starts `plexd-e2e-relay-holder`, which binds `0.0.0.0:3478` without `SO_REUSEADDR` in the systemd container's network namespace, waits up to 10 seconds until `ss -lun` in the holder lists that socket, and runs `systemctl start plexd`; the unit must run a new process. Within 90 seconds the last report must read `bind_failed` on `udp_port` 3478 with `tls` `serving` for the relay host on 443, under the certificate step 2 left in the ACME cache. The next report the mock accepts, a periodic one within 40 seconds, must read the same, since the reporter tries the bind again before each periodic report. The journal of the process must hold exactly one `desktop relay: udp bind failed` at `level=ERROR` with `udp_port=3478`, since a retry that fails again logs at Debug, and `bridge subsystem initialized` with `ingress=true` and `desktop_relay=true`. The step removes the holder. Within 75 seconds the last report must read `serving` on 3478, and within 10 seconds after that the journal must hold `desktop relay: serving over udp` with `udp_port=3478`.

   The relay host and the ingress rules then share 443. Within 60 seconds each, the journal must hold `ingress listener opened` with `listen_port=443` and `desktop relay: tls host claimed` with the host and `tls_port=443`, and the last report must read `serving` on 3478 with `tls` `serving`. `openssl s_client` under `a.ingress.e2e.test` must receive the certificate of `CN=a.ingress.e2e.test`, its rule's target, and within 60 seconds a session under `acme.ingress.e2e.test` must receive a certificate whose issuer names `Pebble Intermediate CA`. With a new credential, a probe over UDP and one over TLS must each print `echo ok` toward the echo.
4. **A released host.** It serves `.bridge.desktop_relay` as `null`. Within 60 seconds the journal must hold `desktop relay: tls host released` with the host and `reason=claim_ended`, and the last report must read exactly `{"state":"serving","udp_port":3478}`. A TLS probe under the relay host must exit 1 with `no connection to <bridge>:443`, and `openssl s_client` under the relay host must receive no certificate, while a session under `a.ingress.e2e.test` still receives the certificate of its rule's target. A probe over UDP must still print `echo ok over udp`.
5. **Opted out of both.** `/etc/plexd/config.yaml` must carry neither an `  ingress_enabled:` nor a `  desktop_relay_enabled:` line, its last block must be `bridge:`, and its last line must be indented. The step appends `  ingress_enabled: false` and `  desktop_relay_enabled: false`, runs `systemctl reset-failed plexd` and `systemctl restart plexd`, and requires a new process. Within 60 seconds its journal must hold `desktop relay: opted out by bridge.desktop_relay_enabled, no relay socket is opened`, and the last report must read exactly `{"state":"opted_out"}`. The journal must hold `bridge subsystem initialized` with `ingress=false` and `desktop_relay=false`, and `public ingress: opted out by bridge.ingress_enabled, no public listener is opened`. It must hold no `desktop relay: serving over udp`, no `desktop relay: udp bind failed` and no `ingress listener opened`. `ss -lun` through `bridge_netns` must list no socket on 3478, and a probe with `-expect unreachable` must print `nothing listens on <bridge>:3478`.
6. **A relay host for an opted-out bridge.** One splice serves the saved peers, the saved policy and the relay host's block of step 2. Within 60 seconds the journal must hold `policy ruleset applied` with the saved `revision_id`, and within 30 seconds after that line `reconciliation cycle completed`. The process must have logged no `desktop relay: tls host claimed`, `nc -z` to 443 must be refused, and within 30 seconds `wg show plexd0 peers` must list the saved key of `...a0b1` and not the relay peer's. The next report the mock accepts, a periodic one within 40 seconds, must read exactly `{"state":"opted_out"}`. A last splice serves `.bridge.desktop_relay` as `null`, as phase 16 left it, the step waits up to 60 seconds for the next `reconciliation cycle completed`, and it removes `plexd-e2e-relay-peer`.

The phase ends by requiring that the journals of the four bridge processes, the one step 7 of phase 16 started, the one of step 24 of phase 16, and the ones steps 3 and 5 started, hold no `desktop relay status: send failed` line, which plexd logs at Warn for a report the mock refused. Both opt-outs stay in `/etc/plexd/config.yaml`, so the later phases run on a bridge that serves neither ingress rules nor the relay, as they did before the relay existed.

### 18. User access through a bridge

The phase serves user access providers on the bridge of phases 16 and 17, which opts out of public ingress and of the desktop relay and sets no `bridge.user_access_enabled`, so user access runs on its default (see [User Access Integration](../bridge/user-access-integration.md)). It ends with the bridge opted out of user access.

**Setup.** It starts `plexd-e2e-meshnode` and `plexd-e2e-device` from the image phase 16 built, with `--cap-add NET_ADMIN` and `--init`, on `plexd-systemd-e2e`. It reads plexd's public key with `wg show plexd0 public-key` through `bridge_netns` of phase 17, which runs it in a container that shares the systemd container's network namespace. The mesh node then becomes the fixture's peer `...a0b2` through `MESH_SETUP` of phase 17, the recipe of the Docker suite's policy phase: its `wg0` gets a key of its own, listen port 51820, the address `10.99.0.3/24`, and plexd as its one peer with the edge PSK the mock derives for that peer, the bridge's address and port 51820 as endpoint, `10.99.0.1/32` as allowed IPs and a keepalive of 5 s. `nc -l -k -v -n 7101` listens on it and logs each peer. The phase splices the mesh node's key and endpoint into peer `...a0b2` of the live snapshot, posts it to `POST /test/configure-state`, requires the live policy to carry the fixture's rule that allows `10.99.0.0/24` to itself, serves it with `configure_policy`, and waits up to 60 seconds for the mesh node's handshake with `plexd0`.

`configure_user_access <tag> <providers-json or null> [secrets-json]` reads the live snapshot, sets `.bridge.user_access` to `{enabled: true, providers: <providers>}`, or to `null` for `null`, leaves the rest of the bridge block as it is, replaces `.secrets` with `secrets-json` when it is given, posts the result to `POST /test/configure-state` and injects a `node_state_updated` event. `wait_user_access_report <tag> <what> <jq-filter>` polls `GET /test/last-request/user-access-status` with `jq -e` every 2 seconds, for 60 seconds unless `UA_REPORT_WAIT` sets another bound. The probe is `nc -z -w 3 10.99.0.3 7101` in the device container. Every `wireguard` provider of the phase has the pool `10.77.0.0/24` and at most 64 devices.

1. **No provider.** Before any provider is served, the last report reads exactly `{"state":"enabled"}`.
2. **A provider.** It serves `field-team` (`...a0e1`, `wireguard`, port 51900) without a device. The report must carry one entry, `up`, with a `public_key` of 44 characters, `connected_devices` 0 and no `reason`. `ip -4 -o address show dev wg-ua-a0a0a0e1` must show `10.77.0.1/24`, and `stat -c %a /var/lib/plexd/user-access/<id>.key` must print `600`.
3. **No device.** The device brings up its `wg0` at `10.77.0.2/24` with a key of its own, the reported key as its peer, the bridge's address and port 51900 as endpoint, `10.99.0.0/24` as allowed IPs and a keepalive of 5 s, and routes `10.99.0.0/24` over it. The probe must fail while the block lists no device.
4. **A device.** It adds the device (`...a0d1`, `e2e-device`) at `10.77.0.2` with its public key. Within 60 seconds the probe must succeed, the mesh node's listener log must name `10.99.0.1`, the bridge's mesh address, and no address of `10.77.0.0/24`, and a report must show `connected_devices` 1.

   **4a. The forwarded TCP MSS clamp.** `/sys/class/net/plexd0/mtu`, read in the systemd container, must hold a number from 1280 to 1420: the suite leaves `wireguard.mtu` unset, so the uplink probe sizes `plexd0`, and the step reads the MTU rather than expecting one. `nft list table ip plexd-mss`, run through a container that shares the systemd container's network namespace, must list exactly one rule for `iifname "plexd0"` and one for `oifname "plexd0"`, since `ClampMSS` flushes the chain before it adds the two, and each must end in `maxseg size set <mtu - 40>`. The running process (`plexd[<MainPID>]:`) must have logged `wireguard: forwarded tcp mss clamped` with `interface=plexd0`, `mss=<mtu - 40>` and `mtu=<mtu>`. The step then reads the `counter packets` value of the `oifname "plexd0"` rule, sets the device's `wg0` to MTU 1500, runs the probe, and sets `wg0` back to 1420, the WireGuard default it came up with in step 3. The probe must succeed, and the counter must have risen by at least 1. At MTU 1500 the device announces MSS 1460, above every clamp plexd programs (1380 at most), so the count does not depend on the runner's uplink. The step compares against the value before the probe, because on a node with a smaller mesh MTU the rule already lowered the device's MSS of 1380 in step 4, and those SYNs alone would pass a check for a count of at least 1. See [Forwarded TCP](../networking/wireguard.md#forwarded-tcp).
5. **A moved mesh address.** `POST /test/readdress` with `{"mesh_ip":"10.99.0.9"}` must answer `200` with `mesh_ip` `10.99.0.9` and `previous_mesh_ip` `10.99.0.1` (see [the mock's route](mock-api-server.md#post-test-readdress)), and a `node_state_updated` event makes plexd pull now. Within 60 seconds the running process (`plexd[<MainPID>]:`) must log `mesh address changed from state pull` with `previous_mesh_ip=10.99.0.1` and `mesh_ip=10.99.0.9`, and `ip -4 -o address show dev plexd0`, run through a container that shares the systemd container's network namespace, must list `10.99.0.9/24` as the one IPv4 address. The mesh node runs no plexd, so `wg set` moves its allowed IPs for the bridge to `10.99.0.9/32` by hand, as its own pull would. With the listener log emptied, the probe must succeed within 60 seconds, and within 30 seconds the log must name `10.99.0.9` as the peer of a connection (`Connection received on 10.99.0.9 <port>`) and no address of `10.77.0.0/24`. plexd replaced the address on `plexd0` in place, so the device's provider and the tunnel to the mesh node stayed up, and the masquerade on `plexd0` gives the device's connections the new address (see [Mesh address changes](../networking/wireguard.md#mesh-address-changes)). The same calls then move the bridge back to `10.99.0.1`, with the mesh node's allowed IPs, and the listener must name `10.99.0.1`. That leaves the bridge as the steps below and phase 19 expect it.
6. **A restart.** `systemctl restart plexd`. Within 60 seconds the new process (`plexd[<MainPID>]:`) must log `user access provider up` for `field-team`, the report's `public_key` must equal the one of step 2, and the probe must succeed without a change on the device.
7. **A killed process.** `systemctl kill --kill-whom=main -s KILL plexd`. The signal goes to the main process alone: in this container systemd cannot signal the unit's other processes and would fail the command. Right after the kill `/sys/class/net/wg-ua-a0a0a0e1` must still exist. Within 60 seconds the unit must have started a process with another MainPID that logs `user access provider up` for `field-team`. The journal must then hold exactly one line `plexd.service: Sent signal SIGKILL to main process <pid> (plexd) on client request.`, with the MainPID of step 6. The killed process left `plexd0` in the kernel as well, so the new process must log `wireguard: replaced an interface an earlier process left behind` and `wireguard interface configured`, each with `interface=plexd0`, and no `wireguard setup failed`. It must log no `user access provider down` for `field-team`; the report must show the same `public_key`, and the probe must succeed.
8. **A taken port.** It serves `clash` (`...a0e3`, port 51820, which `plexd0` holds) before `field-team`. The report must show `clash` `down` with `bind_failed` and `field-team` `up`, and the probe must still succeed.
9. **A vendor provider.** It adds `tailnet` (`...a0e2`, `tailscale`, `auth_secret_name` `ts-join`) with the inventory `[]`. The report must show it `down` with `auth_secret_not_listed`. It then posts the Secret `ts-join` in version 1 to `POST /test/configure-secrets` and serves the inventory `[{"name": "ts-join", "version": 1}]`. Within 90 seconds the report must show `tailnet` `down` with `client_missing`: the image carries no Tailscale client, so the change proves the fetch of the Secret.
10. **A removed provider.** It serves `clash` and `tailnet` without `field-team`. The report must carry no entry with its id, `wg-ua-a0a0a0e1` must be gone within 30 seconds, the key file must be gone, and the probe must fail.
11. **Opted out.** It serves `kept` (`...a0e4`, port 51901) beside `clash` and `tailnet` and waits up to 90 seconds for it to read `up`. It requires the last block of `/etc/plexd/config.yaml` to be the bridge block and neither key to be set, appends `  user_access_enabled: false` and `  user_access_listen_port: 51822`, and runs `systemctl restart plexd`. Within 60 seconds `GET /test/last-request/user-access-status` must return exactly `{"state":"opted_out"}`, and the journal of the new process must hold the Warn `user access: the control plane enables user access, but bridge.user_access_enabled is false` with `providers=3`. That journal must also hold `user access: opted out by bridge.user_access_enabled, no provider is served`, exactly one Warn `bridge: config: user access keys are ignored, the control plane delivers providers` with `keys=[user_access_listen_port]`, and `bridge subsystem initialized` with `user_access=false`. No interface whose name starts with `wg-ua-` may exist, and the key file of `kept` must still exist.

The phase ends by requiring that the journal holds no `user access status: send failed` line, so the mock refused no report.

### 19. Site-to-site through a bridge

The phase serves site-to-site tunnels on the bridge of phases 16 to 18, which opts out of public ingress, of the desktop relay and of user access and sets no `bridge.site_to_site_enabled`, so site-to-site runs on its default (see [Site-to-Site VPN](../bridge/site-to-site-vpn.md)). It keeps phase 18's mesh node, the fixture's peer `...a0b2` at `10.99.0.3` with its listener on 7101, and the policy phase 18 served, which allows `10.99.0.0/24` to itself and has no rule to the site's network. It ends with the bridge opted out of site-to-site.

**Setup.** It starts `plexd-e2e-site` from the image phase 16 built, with `--cap-add NET_ADMIN`, on `plexd-systemd-e2e`. The site holds `10.40.0.1/16` on a `wg0` with a key of its own, listens on UDP 51940, routes `10.99.0.0/24` into that interface, and listens on TCP 7201 with a listener that logs each peer. The mesh node runs no plexd, so the phase adds `10.40.0.0/16` to the allowed IPs of its peer, the bridge, and a route for it through its `wg0` by hand.

`configure_site_to_site <tag> <tunnels-json or null> [secrets-json]` and `wait_site_to_site_report <tag> <what> <jq-filter>` are modelled on `configure_user_access` and `wait_user_access_report` of phase 18: the first sets `.bridge.site_to_site` of the live snapshot to `{enabled: true, tunnels: <tunnels>}`, or to `null` for `null`, replaces `.secrets` with `secrets-json` when it is given, posts the result to `POST /test/configure-state` and injects a `node_state_updated` event; the second polls `GET /test/last-request/site-to-site-status` with `jq -e` until the filter holds. The probe is `nc -z -w 3 10.99.0.3 7101` in the site container.

1. **No tunnel.** Before any tunnel is served, the last report reads exactly `{"state":"enabled"}`.
2. **A tunnel.** It serves `branch` (`0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1e1`, `wireguard`, `listen_port` 51930) with the site's address and port 51940 as remote, the site's public key as `remote_public_key`, `allowed_subnets` `["10.40.0.0/16"]` and no Secret. The report must show it `up` with a `public_key` of 44 characters and `established` false. The interface `wg-s2s-a0a0a1e1` must exist, `ip route show 10.40.0.0/16` must name it, and `/var/lib/plexd/site-to-site/<id>.key` must have mode `600`.
3. **The site answers.** The site takes the reported key as its peer, with the bridge's address and port 51930 as endpoint, `10.99.0.0/24` as allowed IPs and a keepalive of 5 s. Within 60 seconds a report must show `established` true. The probe must succeed, and the mesh node's listener must name `10.99.0.1`, the bridge's mesh address: the bridge rewrote the source.
4. **The bridge's policy.** Under the policy of phase 18, which has no rule to `10.40.0.0/16`, the mesh node's `nc -z -w 3 10.40.0.1 7201` must fail. The phase then adds a rule `any` from `10.99.0.0/24` to `10.40.0.0/16` with `configure_policy`. The same probe must succeed, and the site's listener must name `10.99.0.3`. The pair proves that the bridge's compiled policy filters mesh traffic into the tunnel and that its source stays unchanged.
5. **A preshared key.** The tunnel gains `auth_secret_name` `s2s-psk` while the inventory does not list it: the report must show `branch` `down` with `auth_secret_not_listed`. The phase posts the Secret with a value `wg genpsk` printed to `POST /test/configure-secrets` and lists it in the inventory, and the report must show `branch` `up`. The site sets the same preshared key; within 60 seconds `established` must be true and the probe of step 3 must succeed.
6. **A restart.** `systemctl restart plexd`. The report's `public_key` must equal the one of step 2, `established` must return to true, and the probe of step 3 must succeed without a change on the site.
7. **A killed process.** `systemctl kill --kill-whom=main -s KILL plexd`, which leaves the interface in the kernel. Once the unit has started the process again, the report must show `branch` `up` with the same `public_key`, the journal of the new process must hold no `site-to-site tunnel down` line for it, and the probe must succeed.
8. **Tunnels that are down.** It adds a second `wireguard` tunnel on port 51820, which `plexd0` holds, with `allowed_subnets` `["10.41.0.0/16"]`: the report must show it `down` with `bind_failed`, and `branch` `up`. A third, with `remote_host` `nosuch.invalid` and `["10.42.0.0/16"]`, must read `down` with `remote_host_unresolved`. An `openvpn` tunnel with `["10.43.0.0/16"]` that names the Secret `s2s-ovpn`, listed in the inventory, whose value is a static key in OpenVPN's file format, must read `down` with `client_missing`: the image carries no `openvpn`. The step uses `openvpn` because its link is a tun device, which every runner has; whether a runner's kernel has the xfrm interface module is left to `TestNetlinkVPNController_RealLinks`.
9. **A removed tunnel.** It serves the three tunnels of step 8 without `branch`. Its interface, its route and its key file must be gone, the report must carry no entry with its id, and the probe of step 3 must fail.
10. **Opted out.** It serves `kept` (`wireguard`, port 51931, `["10.44.0.0/16"]`) beside the three tunnels of step 8 and waits for it to read `up`. It appends `  site_to_site_enabled: false` and `  site_to_site_listen_port: 51823` to the bridge block of `/etc/plexd/config.yaml` and runs `systemctl restart plexd`. `GET /test/last-request/site-to-site-status` must then return exactly `{"state":"opted_out"}`, no interface whose name starts with `wg-s2s-`, `xf-s2s-` or `ov-s2s-` may exist, and the key file of `kept` must still exist. The journal of the new process must hold `site-to-site: opted out by bridge.site_to_site_enabled, no tunnel is served`, the Warn `site-to-site: the control plane enables site-to-site tunnels, but bridge.site_to_site_enabled is false` with `tunnels=4`, and exactly one Warn `bridge: config: site-to-site keys are ignored, the control plane delivers tunnels` with `keys=[site_to_site_listen_port]`.

The phase ends by requiring that the journal holds no `site-to-site status: send failed` line, so the mock refused no report.

### 20. Forwarding between Areas on a border Node

The phase makes the bridge of phases 16 to 19 a border Node of an Area and forwards between two of its mesh peers (see [Forwarding on a border Node](../networking/wireguard.md#forwarding-on-a-border-node)). The container is privileged, so plexd can write the forwarding switch of `plexd0`. plexd runs in bridge mode, whose setup raised the switch already, so the switch reads `1` throughout, and the raise and the restore write nothing; `TestAreaForwarding_Real` proves the raise and the restore (see [CI Workflow](ci-workflow.md)). The phase keeps phase 18's mesh node, the fixture's peer `...a0b2` at `10.99.0.3`.

**Setup.** It starts `plexd-e2e-area` from the image phase 16 built, with `--cap-add NET_ADMIN`, on `plexd-systemd-e2e`, as the fixture's peer `...a0b1`, wired to plexd as phase 18 wires the mesh node: its `wg0` gets a key of its own and the address `10.99.0.2/24`, plexd is its one peer with the edge PSK the mock derives for `...a0b1`, and the phase splices its key and endpoint into the peer. It also holds `10.62.0.1`, an address of another Area, and listens on TCP 7301 with a listener that logs each peer. Neither the mesh node nor the area node runs plexd, so the phase routes by hand, as phase 19 does: the mesh node allows `10.62.0.0/16` from its peer, the bridge, and routes it through its `wg0`, and the area node allows `10.99.0.3/32` from the bridge. The mesh node and the area node each count the ICMP redirects that reach them in an input hook of their own. Kernel WireGuard turns `send_redirects` off on its device and on `all` whenever the device comes up, so the bridge's kernel would send no redirect for the forwarded flow and the counters would stay at 0 with or without the redirect drop; the phase records `net.ipv4.conf.plexd0.send_redirects` and writes `1` to it, as an operator could. It keeps the policy phase 19 served and fails unless the live snapshot carries no `area` block and that policy holds no rule that admits TCP from `10.99.0.3` to `10.62.0.1:7301`. The phase splices `.area` into the live snapshot the way `configure_site_to_site` splices its block and reads the kernel through `bridge_netns`. The probe is a TCP connection from the mesh node, `10.99.0.3`, to `10.62.0.1:7301`.

1. **A border Node.** One splice makes `...a0b1` the area node and serves `area` `{border: true, routes: [{prefixes: ["10.62.0.0/16"], via: [...a0b1]}]}`. plexd must log `area forwarding enabled` and `wireguard: area route assigned` with `border=<...a0b1>`, route `10.62.0.0/16` through `plexd0`, and list it on the area node's key alone, and the area node's handshake must complete.
2. **Features.** The heartbeat the mock accepted after the phase started must list exactly `mesh_readdress`, `area_routes`, `desktop_relay` and `area_forwarding` in `features`, in that order, with `desktop_relay` because the config sets no `tunnel` block, whose defaults allow desktop sessions, and WireGuard came up, and the journal must hold at least one `area forwarding declared` line with `interface=plexd0` and `switch=writable`: the unit's plexd can write the forwarding switch.
3. **Forwarded.** The probe must connect, and the area node's listener must name `10.99.0.3`, the mesh node: the bridge forwarded the connection with the source unchanged, ahead of a policy that holds no rule for it. `plexd-mesh-forward` must hold the transit accept with a counter above 0. With `send_redirects` reading `1` on `plexd0`, the redirect drop of `plexd-mesh-output` must count above 0 while the redirect counters of the mesh node and the area node stay at 0: the drop stopped the redirects the bridge's kernel sent for the forwarded flow (see [Transit Rules](../networking/nftables-firewall.md#transit-rules)).
4. **No border Node.** A pull with `border: false` must log `area forwarding disabled` and make the same probe fail, with no new connection at the listener. The chain must show the transit drop, whose counter rises with the probe, in place of the accept.
5. **A border Node again.** `border: true` must log `area forwarding enabled`, and the probe connects again through the transit accept.

   Steps 5a to 5e put a host firewall in front of the bridge and check the [host firewall guard](../networking/host-firewall.md). plexd holds the `area_transit` path from its start, since it declares `area_forwarding`, and the two `bridge_access` paths between `plexd0` and the access interface `eth0` from its bridge setup. The bridge serves no user access and no tunnel, so these three directions are every path it forwards.

   5a. **A host firewall drops forwarded traffic.** Through `bridge_netns`, `nft -f -` creates `table ip filter { chain DOCKER-USER {}; chain FORWARD { type filter hook forward priority filter; policy drop; jump DOCKER-USER } }`, Docker's chains in brief; the step fails if the namespace holds `table ip filter` already. Within 10 seconds `nft list chain ip filter DOCKER-USER` must hold the comments `plexd forward plexd0 plexd0`, `plexd forward plexd0 eth0` and `plexd forward eth0 plexd0`, each once, and `FORWARD` must hold none: the guard put its accepts at the head of the chain `FORWARD` jumps to before its policy drops. The journal must hold `host firewall opened for forwarding` with `path=area_transit`, `table="ip filter"` and `chain=DOCKER-USER`, and the probe must connect.

   5b. **A reload.** One `nft -f -` deletes the table and creates it again, as a firewall reload does, which takes the accepts with it. Within 5 seconds the three accepts must be back, and the journal must hold a new `host firewall opened for forwarding` line for `area_transit` with `trigger=nftables_change`: the change watch triggered the check. The guard also checks every `heartbeat.interval`, 30 seconds. When that check runs within the second after the reload, it opens the table first and logs `trigger=interval`; the step then reloads once more, more than 15 seconds before the next interval check, and that reload must be opened with `trigger=nftables_change`.

   5c. **Opening disabled.** The phase appends `policy:` with `open_host_firewall: false` to `/etc/plexd/config.yaml`, and fails instead if a line starting with `policy:` exists. It runs `systemctl restart plexd`. The stopped process must have logged `host firewall accept removed` for each of the three accepts. The new process must log `area forwarding enabled`, `host firewall opening disabled by policy.open_host_firewall` exactly once, and the Warn `host firewall drops forwarded traffic` with `path=area_transit`, `backend=nftables`, `table="ip filter"`, `chain=FORWARD`, `reason=opening_disabled` and the rule `nft insert rule ip filter DOCKER-USER iifname "plexd0" oifname "plexd0" accept`. Table `ip filter` must hold no `plexd forward` rule while `plexd-mesh-forward` holds the transit accept. The restart removed `plexd0`, and the mesh node and the area node still hold sessions of the removed device, so the phase waits until `plexd0` has a new interface index and a handshake with both before the probe, which must then fail with no new connection at the listener. Within 45 seconds a heartbeat newer than the restart must carry a `forwarding_blocked` equal to these three entries, in the order the guard sorts them (by `path`, `id`, `in` and `out`): `{"path":"area_transit","in":"plexd0","out":"plexd0","backend":"nftables","table":"ip filter","chain":"FORWARD","reason":"opening_disabled"}` and the same for `bridge_access` with `in` `eth0` and `out` `plexd0`, then with `in` `plexd0` and `out` `eth0`.

   5d. **The operator's accept.** The phase runs the rule the Warn names. Within 45 seconds the journal must hold `host firewall no longer drops forwarded traffic` with `path=area_transit`, the probe must connect, and a heartbeat sent after the rule must carry a `forwarding_blocked` with only the two `bridge_access` entries. `DOCKER-USER` must still hold no `plexd forward` rule: the guard honors an accept that matches on interfaces alone and writes nothing of its own.

   5e. **Back to the start.** The phase deletes the table and removes the `policy:` block, which must be the last two lines of the file, so the file reads as it did before step 5c. It restarts plexd. The new process must log `area forwarding enabled`, and a heartbeat it sent after its first one must carry no `forwarding_blocked`: the first goes out at step 17, before the guard's start check at step 17g, so it lacks the member whatever the guard finds. The probe must connect, so step 6's failing probe starts from a working path. The process of steps 5c and 5d must have logged no `agent: heartbeat: rejected as malformed`: the mock captures a heartbeat body before it validates it, and the line proves that it accepted the bodies that carried `forwarding_blocked`.
6. **No Area.** `"area": null` must log `area forwarding disabled` and `wireguard: area route released`, leave neither transit rule in the two chains, and make the probe fail: the bridge's compiled policy decides again, and the route through `plexd0` is gone.
7. **Restore.** The phase serves the saved peers again, which gives `...a0b1` its fixture key back, and waits for `plexd0` to list that key. It removes the area node, takes back the network, the route and the redirect counter it added on the mesh node, and writes the old value back to `plexd0`'s `send_redirects`.

The forwarding switch of `plexd0` must read `1` at the start and after steps 1, 4 and 6. The restarts of steps 5c and 5e do not change that: each creates `plexd0` again, and the bridge setup raises its switch before the area forwarder exists. The new device comes up with `send_redirects` at `0`, which step 3 alone depends on, and step 7 writes the recorded value back as before. Steps 6 and 7 take their journal and connection baselines after the restarts.

### 21. Restart without the control plane

The phase checks the [stored state](../core/reconciliation.md#stored-state) and its [maximum age](../core/reconciliation.md#state-freshness) under the shipped unit, with the mock API container paused through `docker pause`, so every request plexd sends it hangs until plexd's request timeout. While it holds the mock paused it sets `MOCK_PAUSED`, and `fail` and the EXIT trap unpause it through `unpause_mock`. `rs_freshness <tag> <block>` splices the block into the live snapshot as `state_freshness`, posts it with `POST /test/configure-state` and injects a `node_state_updated` nudge, as `configure_policy` does for the policy. The phase reads `plexd0` through `bridge_netns wg show plexd0 peers`, since the systemd image carries no `wg`, and matches journal lines by the `plexd[<pid>]:` of the process it means.

1. **The peer.** The mock must serve `state_freshness` `null`, the fixture's, and `plexd0` must list peer `0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1` by the public key the snapshot serves for it.
2. **A maximum age.** `rs_freshness` serves `{"max_age_seconds":180}`, three times the default 60-second reconcile interval. Within 60 seconds the running process must log `state freshness limit set` with `max_age=3m0s`, and within 30 seconds `/var/lib/plexd/desired-state.json` must carry `"max_age_seconds":180`.
3. **The withdrawal.** The phase pauses the mock. The limit counts from the last successful pull, which the heartbeat's `reconcile: true` asks for every 30 seconds, so it lies up to 30 seconds before the pause. 100 seconds after the pause `plexd0` must still list the peer, and 200 seconds after it `plexd0` must list no peer, and the running process must have logged `desired state withdrawn`.
4. **A restart past the limit.** `systemctl restart plexd`, the mock still paused. Within 60 seconds the new process must log `stored state older than the limit, not restored`, and `plexd0` must list no peer.
5. **The control plane answers.** `unpause_mock`. Within 90 seconds `plexd0` must list the peer again, programmed by the next pull.
6. **No limit.** `rs_freshness` serves `{}`. Within 60 seconds the process must log `state freshness limit removed`, and within 30 seconds the stored state must carry no `max_age_seconds`. The phase pauses the mock again and runs `systemctl restart plexd`. Within 60 seconds the new process must log `stored state restored`, `plexd0` must list the peer, and `wg show plexd0 preshared-keys` must give the peer a key other than `(none)`: the stored edge PSK.
7. **The fixture again.** `unpause_mock`, and `rs_freshness` serves `null`, which the mock must then serve.

### 22. Serving as an uplink Node

The phase serves the [uplink role](../networking/uplink-node.md) on the unit's plexd and drives the listener with curl 8.14.1, which enforces a proxy pin, from a fresh container of `plexd-ingress-target:e2e` on the suite's network per run, with `--max-time 20`. It runs after every other phase that runs the unit but phases 23, 24, 26, 27 and 29, and before the proxy phase, whose joins come after every phase that runs the unit but phases 26, 27 and 29. `UL_IP` is the systemd container's address on the network and `UL_NET` the network's subnet. Before the first step the phase configures the pull key `site-e2e`, id `0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1`, with a 40-character secret for the node through `POST /test/configure-uplink-keys`. A splice serves the `uplink` block in the live snapshot and nudges plexd with a `node_state_updated` event, through the Areas phase's `area_splice`. The role serves port 8443, the sources `[UL_NET]`, the key `site-e2e` and the destination `plexd-e2e-mockapi:8444`. A report check waits until the mock's `uplink_status_count` has grown past a count taken before and the last `uplink-status` body matches. A restart stops the unit, takes that count 2 seconds later and starts it again, so no report of the old process counts for the new one.

1. **No consent.** The splice serves the role. Within 90 seconds the last report must be `{"state":"not_consented"}` and the journal must hold a new `uplink: the control plane assigns the uplink role, but uplink.enabled is false` with `listen_port=8443`.
2. **Consent.** The phase writes `/etc/plexd/uplink-local.key` with mode 0600 and a second 40-character secret, fails if the config has an `uplink:` line, appends the block below and restarts. Within 90 seconds the last report must be `running` on 8443 with a 44-character fingerprint, kept as `UL_FP`, and `addresses` must hold `UL_IP` and not the node's mesh IP. `/var/lib/plexd/uplink-tls.key` must have mode 600. The running listener is announced over mDNS: the helper `ul_wait_browse` asks the mock's [`GET /test/mdns-browse`](mock-api-server.md#get-test-mdns-browse) every second until, within 30 seconds, it answers exactly one record with `source` `mdns`, the node's id, port 8443, the fingerprint `UL_FP`, `control_plane` `plexd-e2e-mockapi:8080`, the address of the unit's base URL, and `UL_IP` and not the node's mesh IP among its `addresses`. Any status but `200` fails at once. Within 30 seconds the process must then log `uplink: answering mDNS queries` with `port=8443`.
3. **The pull key.** `curl -sS -p --proxy https://UL_IP:8443 --proxy-insecure --proxy-pinnedpubkey sha256//UL_FP --proxy-user site-e2e:<secret> http://plexd-e2e-mockapi:8080/v1/health` must exit 0 with the body the mock's `/v1/health` gives directly, and within 10 seconds the process must log a new `uplink: tunnel closed` with `destination=plexd-e2e-mockapi:8080` and `key=site-e2e`.
4. **The local key.** The same with `site-local` and its secret must exit 0.
5. **Refused credentials.** A wrong secret and no `--proxy-user` must each exit 56, and `-w '%{http_connect}'` must print `407`.
6. **A wrong pin.** A pin of 44 `A`s must exit 90, and 2 seconds later the journal must hold no new `uplink: tunnel closed`: curl stops before it sends the `CONNECT`.
7. **A destination outside the role.** `http://plexd-e2e-mockapi:8081/` must exit 56 with `http_connect` `403`.
8. **A destination of the role.** The phase writes the CA from `GET /test/tls-ca` to a host directory, which each client container mounts at `/ul`. The pinned curl with `--cacert /ul/ca.pem` against `https://plexd-e2e-mockapi:8444/v1/health` must exit 0, so the inner TLS session ran from curl to the mock's listener through the tunnel.
9. **No source allowed by both.** The splice serves `allowed_sources` `["192.0.2.0/24"]`. Within 90 seconds a client run must exit non-zero while the journal holds a new `uplink: connection refused` with `reason=source`. The splice then serves `[UL_NET]` again, and within 90 seconds a client run must exit 0.
10. **The host firewall.** `nft list tables` through `bridge_netns` must hold no `table inet filter`. The phase creates `table inet filter { chain input { type filter hook input priority filter; policy drop; ct state established,related accept; iifname "lo" accept; } }`. Within 10 seconds `nft list chain inet filter input` must hold the comment `plexd uplink 8443 UL_NET` exactly once, and the journal must hold a new `host firewall opened for uplink connections` with `port=8443`, `source=UL_NET`, `table="inet filter"` and `chain=input`. A client run must then exit 0. The phase deletes the table.
11. **The key survives a restart, and `announce: false`.** The phase appends `  announce: false` to the config, which extends the uplink block, and restarts. The next report must be `running` with the fingerprint `UL_FP`, the mock's browse must answer `[]` within 10 seconds, and the new process must have logged no `uplink: answering mDNS queries`.
12. **The role withdrawn.** The splice serves `serve` `null`. Within 90 seconds the last report must be `{"state":"stopped"}`, and a client run must exit 7: nothing listens on port 8443.
13. **Back to the start.** The phase checks that the config ends with the block it appended in steps 2 and 11, removes those eight lines, and wants the config as it read before step 2. It deletes the local key file, posts `{"keys":[]}`, serves `{"serve":null,"uplinks":[]}` and restarts the unit. 5 seconds later `systemctl is-active plexd` must print `active` with the same `MainPID`. The phase then runs `systemctl reset-failed plexd`. Its three starts and the two restarts of the phase before it can fill the unit's start limit of 5 starts in 60 seconds on a fast runner, and systemd would refuse the proxy phase's first start with `start-limit-hit`.

```yaml
uplink:
  enabled: true
  allowed_sources:
    - <UL_NET>
  access_keys:
    - name: site-local
      secret_file: /etc/plexd/uplink-local.key
```

Step 11 appends `  announce: false` to this block. The mock browses mDNS from its own container on the suite's network, which shares a link with the systemd container: each `GET /test/mdns-browse` reads answers for 1 second, bounded by 2 seconds, and answers the records it found with the fingerprint in padded standard base64, the form of `UL_FP`.

### 23. Reaching the control plane through uplink Nodes

The phase runs the unit's plexd through the mock's [uplink stand-ins](mock-api-server.md#put-test-uplink-standins-name), TLS CONNECT proxies it starts and stops with `PUT` and `DELETE /test/uplink-standins/{name}`. Each admits a tunnel to `mock-api:8444` alone, asks for its access key, and keeps its key, and so its fingerprint, for the mock's life. A is `0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1`, stand-in `a` on port 8447 with the key `site-a` (`...a0c2`); B is `0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d2`, stand-in `b` on port 8448 with the key `site-b` (`...a0c3`). `POST /test/configure-uplink-keys` serves both keys, each with a 41-character secret, to the node. "The path" is the last heartbeat's `control_plane_path`, which the helper `uc_wait_path` polls every 2 seconds until it matches. The pull's entries carry the mock container's address. A restart stops the unit, reads the counters 2 seconds later and starts it again. The `px_*` helpers that do this, and the `uc_*` helpers of this phase, are defined here and serve phases 24, 25, 26 and 27 as well.

First, `getent hosts mock-api` must exit 2 in the systemd container: only an uplink Node reaches the control plane's name.

1. **A local entry.** The phase copies `/etc/plexd/config.yaml` and `/etc/plexd/environment`, writes A's secret to `/etc/plexd/uplink-site-a.key` with mode 0600, inserts the line below under `api:` after its `base_url` line, appends `PLEXD_API=https://mock-api:8444` and `PLEXD_API_TLS_CA_FILE=/etc/plexd/mock-ca.pem` to the environment file, and restarts. Within 90 seconds `heartbeat_count`, `state_count` and `events_request_count` must grow, `registration_count` must not change, and the path must read `{"kind":"uplink","uplink_node_id":"0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1"}`. The new process's journal must hold Warn `control plane path failed` with `path=direct` and Info `control plane path changed` with `to=uplink`, A's id as `to_uplink_node_id` and `reason=failover`, and neither secret. `uplink_standins.a` must count new tunnels to `mock-api:8444` alone, and `uplink_standins.b` nothing new.
2. **The pull's list.** A splice serves A (priority 100) and B (priority 200) with their keys. Within 90 seconds `uplink_access_key_count` must grow by exactly 2, and `/var/lib/plexd/desired-state.json` must hold 2 `uplinks` and 2 `uplink_access_keys`, and neither secret in clear or in base64.
3. **Failover.** The phase stops stand-in `a`. Within 90 seconds the path must read B, the journal must hold `control plane path changed` from A to B with `reason=failover`, and `uplink_standins.b` must count new tunnels.
4. **Return.** The phase starts stand-in `a` again, which must answer the fingerprint it answered before. Within 90 seconds the path must read A, and the journal must hold a new `control plane path changed` to A with `reason=preferred`.
5. **Restore.** The phase restores `config.yaml`, which drops the local entry, removes the key file, and restarts. The journal must hold `uplink: uplink Nodes restored` with `entries=2 keys=2`, the path must read A, and `uplink_access_key_count` must not change through the first pull after the restart, which the phase knows is over when a second pull arrived.
6. **The entry in use.** A splice serves B alone. The journal must log `uplink: the uplink Node in use is no longer listed, kept while it works` with A's id within 90 seconds, and the next heartbeat must still name A. After the phase stops stand-in `a`, the path must read B within 90 seconds.
7. **Back to the start.** The phase stops stand-in `b`, restores the environment file or removes it when there was none, checks that `config.yaml` reads as before step 1, serves `{"keys":[]}` and the block `{"serve":null,"uplinks":[]}`, and restarts. Within 90 seconds the path must read `{"kind":"direct"}`, and the unit must be active with the process the restart started. The phase ends with `systemctl reset-failed plexd`, as phase 22 does: it starts the unit three times, and the discovery phase after it starts the unit again within a minute.

```yaml
  uplinks: [{node_id: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1", addresses: [plexd-e2e-mockapi], port: 8447, fingerprint: "<a's fingerprint>", access_key: {name: site-a, secret_file: /etc/plexd/uplink-site-a.key}}]
```

### 24. Discovering uplink Nodes

The phase runs the unit's plexd through uplink Nodes it [discovers](../networking/uplink-node.md#discovering-uplink-nodes) and no entry names: in the site's DNS, which the mock's [DNS stub](mock-api-server.md#dns-stub) stands in for with the records of [`PUT /test/dnssd/{domain}`](mock-api-server.md#put-test-dnssd-domain), and on the link over mDNS, which a stand-in answers when its `PUT` carries `announce`. The uplink Nodes are three of the mock's stand-ins: D is `0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d3`, stand-in `d` on port 8450 without a key; E is `0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d4`, stand-in `e` on port 8451 with the key `site-e` and a 41-character secret; M is `0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d5`, stand-in `m` on port 8452 without a key, which announces itself. The site's domain is `site.e2e`. Each instance's label is its stand-in's name, and its records hold the SRV target `standin-<name>.site.e2e.`, whose `A` record is the mock container's address, priority 10, weight 0, the stand-in's port, and the TXT strings `id=<node id>`, `fp=<the stand-in's fingerprint>` and `cp=mock-api:8444`.

First the phase copies `/etc/plexd/config.yaml` to `config.yaml.before-discovery`, `/etc/resolv.conf` to `/etc/resolv.conf.before-discovery` and `/etc/plexd/environment` to `environment.before-discovery`, or notes that there is none. It appends `PLEXD_API=https://mock-api:8444` and `PLEXD_API_TLS_CA_FILE=/etc/plexd/mock-ca.pem` to the environment file, as phase 23 does, so the base URL is `https` and discovery is active. The pull lists no uplink Node after phase 23, so the direct connection is the only ranked route, and a dial whose direct connection fails discovers. While steps 1 to 3 point `/etc/resolv.conf` at the stub, `mock-api` resolves to `198.51.100.53`, which nothing answers, so the direct connection fails after the connect timeout; in step 4 the name does not resolve. The phase writes `/etc/resolv.conf` in place with `cat`, because Docker bind-mounts it, and restores it from its copy the same way. Each restart runs `systemctl reset-failed plexd` and then the restart of phase 23: the phase restarts the unit five times, and the unit allows 5 starts in 60 seconds. "The path" is the last heartbeat's `control_plane_path`, as in phase 23.

1. **The site's DNS.** The phase starts stand-in `d`, publishes instance `d` under `site.e2e`, writes `/etc/resolv.conf` as `nameserver <the mock's address>` and `search site.e2e`, reads the stub's counts from `GET /test/dnssd`, and restarts. Within 90 seconds the path must read D. Within 120 seconds of the restart `heartbeat_count` must grow and `state_count` must grow by 2 or more, so the first pull's handlers are done, and `registration_count` must not change. The new process's journal must hold `uplink discovery found uplink Nodes` with `component=discovery`, `dns=1`, `mdns=0` and D's id as `uplink_node_ids`, and `control plane path changed` with `to=uplink`, D's id as `to_uplink_node_id`, `to_discovered=dns` and `reason=failover`. The stub's PTR, SRV and TXT counts must each have grown, `uplink_standins.d` must count new tunnels, with `["mock-api:8444"]` as its targets, and `/var/lib/plexd/desired-state.json` must be a JSON object that does not hold D's id: plexd stores no discovered route.
2. **An unknown fingerprint gets no key.** The phase stops stand-in `d`, starts stand-in `e` with the key `site-e`, publishes instance `e` in place of `d`, and restarts. No entry plexd holds has `e`'s fingerprint, so plexd sends it no key. Within 90 seconds `uplink_standins.e.refused_auth` must grow, while its `tunnels` must not, and within 30 seconds after that the journal must hold `control plane path failed` with `path=uplink`, E's id as `uplink_node_id` and `discovered=dns`.
3. **A known fingerprint gets its entry's key.** The phase writes the secret of `site-e` to `/etc/plexd/uplink-site-e.key` under `umask 077`, inserts the line below under `api:` after its `base_url` line, and restarts. The entry pins `e`'s fingerprint at `192.0.2.1`, which nothing answers, so only the discovered E, which takes the entry's key, reaches stand-in `e`. Within 90 seconds the path must read E. The journal must hold `control plane path changed` to E with `to_discovered=dns` and `reason=failover`, and no line with the secret, and `uplink_standins.e` must count new tunnels.
4. **mDNS.** The phase restores `config.yaml` and `/etc/resolv.conf` from their copies, removes the key file, deletes the domain and stand-in `e`, starts stand-in `m` with `announce`, M's id and `control_plane` `mock-api:8444`, and restarts. Within 90 seconds the path must read M. The journal must hold `uplink discovery found uplink Nodes` with `component=discovery`, `dns=0`, `mdns=1` and M's id, and `control plane path changed` to M with `to_discovered=mdns` and `reason=failover`. `uplink_standins.m` must count new tunnels, with `["mock-api:8444"]` as its targets.
5. **Back to the start.** The phase stops stand-in `m`, restores the environment file or removes it when there was none, checks that `config.yaml` and `/etc/resolv.conf` read as before the phase, and restarts. Within 90 seconds the path must read `{"kind":"direct"}`, the unit must be active with the process the restart started, and the mock's browse must answer `[]` within 10 seconds. The phase ends with `systemctl reset-failed plexd`, because the proxy phase after it starts the unit twice within a minute, and removes the copies of `config.yaml` and `/etc/resolv.conf`.

```yaml
  uplinks: [{node_id: "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d4", addresses: [192.0.2.1], port: 8451, fingerprint: "<e's fingerprint>", access_key: {name: site-e, secret_file: /etc/plexd/uplink-site-e.key}}]
```

### 25. Control plane through an HTTP proxy

The phase runs plexd through the mock's two [CONNECT proxies](mock-api-server.md#get-test-proxy), a plain one on port 8445 and a TLS one on port 8446. They ask for the credentials `e2e:proxy-secret`, admit a tunnel to `mock-api:8444` alone, and connect it to the mock's TLS listener. The mock's leaf names `mock-api`, and the suite's network does not resolve that name, so only a client that uses a proxy reaches `https://mock-api:8444`. The phase reads the proxies' counters from `GET /test/proxy` and fails on a body that lacks one, and it does the same with the assertion counters it compares.

First the phase computes `CA_PIN`, the pin of the mock's CA: the base64 of the SHA-256 of the SubjectPublicKeyInfo of `/etc/plexd/mock-ca.pem`, computed with `openssl` and `base64` in the systemd container. It fails unless the pin is 44 characters. Part one's unit and the pin cases of phase 28 use it.

Part one runs the unit's plexd, configured through `/etc/plexd/environment`:

1. **Control.** `getent hosts mock-api` must exit 2 in the systemd container, the status for a name it does not find.
2. **Through the TLS proxy.** The phase copies `/etc/plexd/environment`, which phase 16 wrote, or notes that there is none, and appends the lines below. `/etc/plexd/proxy-password` has mode 0600 and holds `proxy-secret` and a newline. The phase stops the unit, reads the counters 2 seconds later, and starts the unit again, so nothing the old process sent counts for the new one. Within 60 seconds the new process must log `control plane reached through an HTTP proxy` with `proxy=https://e2e:xxxxx@plexd-e2e-mockapi:8446`, and `control plane key pins loaded` with `count=1`: the unit runs with the mock's CA pinned through `PLEXD_API_PINNED_KEYS`.
3. **Heartbeat, pull and event stream.** Within 90 seconds of the start, `heartbeat_count`, `state_count` and `events_request_count` must each have grown, and `registration_count` must not have changed. The last heartbeat's `control_plane_path` must be `{"kind":"proxy"}`, and its body must not contain `plexd-e2e-mockapi`, the proxy's host.
4. **A terminal session.** The phase configures an ssh session of its own for `root`, waits for its `session_started` row, and logs in once with the helpers of phase 12. `id -un` must print `root`, and `session_connection_count` must grow by exactly 1. plexd opens the session's WebSocket only after the mock publishes `session_connect`, so the login also proves that the event stream delivers through the proxy. `GET /test/proxy` must then show more tunnels for the TLS proxy than before the start, `["mock-api:8444"]` as its targets, no refused credentials, and no new tunnel for the plain proxy. The same process must still run, and no line of the unit's journal since the start may contain `proxy-secret`. The phase then removes the session and waits for its `session_ended` row, because the next start would begin it again.
5. **The direct path again.** The phase restores the environment file, removes the password file, checks that the restored file does not set `PLEXD_API_PINNED_KEYS`, and stops and starts the unit as before. `heartbeat_count` must grow within 90 seconds, and the last heartbeat's `control_plane_path` must be `{"kind":"direct"}` again. After that, the journal since the start must hold no `control plane reached through an HTTP proxy` line, and the counters of both proxies must not have changed.

```bash
PLEXD_API=https://mock-api:8444
PLEXD_API_TLS_CA_FILE=/etc/plexd/mock-ca.pem
PLEXD_API_PROXY=https://e2e@plexd-e2e-mockapi:8446
PLEXD_API_PROXY_CA_FILE=/etc/plexd/mock-ca.pem
PLEXD_API_PROXY_PASSWORD_FILE=/etc/plexd/proxy-password
PLEXD_API_PINNED_KEYS=<CA_PIN>
```

Part two runs `plexd join` eleven times outside the unit, with the helper `ca_join` that phase 28 describes, against `https://mock-api:8444`. The nine numbered cases add `tls_ca_file: /etc/plexd/mock-ca.pem`, and the two skip-verify cases after cases 6 and 9 do not, because that file beside the option would draw the older refusal `tls_ca_file and tls_insecure_skip_verify are mutually exclusive` first. A join that must fail has to exit non-zero and leave `registration_count` unchanged. A join that must register has to exit `0`, print `node_id:`, and raise `registration_count` by exactly 1.

1. **`direct`.** Without a proxy, and with `HTTPS_PROXY=http://plexd-e2e-mockapi:8445` in the environment of the `docker exec`, join must fail. Its stderr must contain `lookup mock-api` and `HTTPS_PROXY is set but the control plane client does not read it`, and neither proxy's counters may change.
2. **`http-base-url`.** With `base_url: http://plexd-e2e-mockapi:8080` and the plain proxy, join must fail with `api: config: proxy_url needs an https base_url`, and neither proxy's counters may change.
3. **`no-credentials`.** With the plain proxy and no credentials, join must fail with `refused CONNECT to mock-api:8444: 407 Proxy Authentication Required`, and the plain proxy's `refused_auth` must grow.
4. **`missing-password-file`.** With `proxy_url: http://e2e@plexd-e2e-mockapi:8445` and `proxy_password_file: /etc/plexd/missing-proxy-password`, join must fail. One line of its stderr must contain both `plexd join: create client: api: config: proxy_password_file:` and the path, and neither proxy's counters may change.
5. **`tls-proxy-without-ca`.** With the TLS proxy, its credentials and no `proxy_ca_file`, join must fail, although `tls_ca_file` names the CA that signed the proxy's certificate. One line of its stderr must contain `proxyconnect` and `x509: certificate signed by unknown authority`, stderr must not contain `proxy-secret`, and the TLS proxy must count no new tunnel.
6. **`plain-proxy`.** With the plain proxy and its credentials, join must register. stderr must not contain `proxy-secret`, and the plain proxy must count a new tunnel. Case `skip-verify-proxy` follows: with the same `proxy_url`, `tls_insecure_skip_verify: true` and no `tls_ca_file`, join must fail with `api: config: tls_insecure_skip_verify cannot be used with proxy_url`, and neither proxy may count a new tunnel.
7. **`tls-proxy`.** With the URL of `tls-proxy-without-ca` and `proxy_ca_file: /etc/plexd/mock-ca.pem`, join must register, and the TLS proxy must count a new tunnel.
8. **`uplink-wrong-pin`.** The phase starts stand-in `join` on port 8449 with the key `site-join` and writes its 41-character secret to `/etc/plexd/uplink-join.key`. With an `uplinks` entry for `plexd-e2e-mockapi:8449` that names that key and pins stand-in `a`'s fingerprint from phase 23, join must fail. One line of its stderr must contain both `uplink Node` and `the listener's key does not match the pinned fingerprint`, and `uplink_standins.join` must count no tunnel, no refused credentials and no other request: the pin stops the dial before a CONNECT, so the key never goes.
9. **`uplink`.** With the same entry and stand-in `join`'s own fingerprint, join must register, and `uplink_standins.join.tunnels` must grow. Case `skip-verify-uplinks` follows: with that entry, `tls_insecure_skip_verify: true` and no `tls_ca_file`, join must fail with `api: config: tls_insecure_skip_verify cannot be used with uplinks`, and `uplink_standins.join.tunnels` must not grow. The phase then stops the stand-in and removes the key file.

Part one comes first because a join that registers replaces the public key the mock compares key rotations against. Phases 26, 27 and 29 run the unit after these joins, which is harmless: no heartbeat response asks for a key rotation once the suite's early check of the heartbeat-triggered reconcile has set `rotate_keys` back to false.

### 26. Agent settings from the control plane

The phase runs the unit's plexd with the agent settings the pull's `agent_settings` block delivers, and checks the report plexd sends with `PUT /v1/nodes/{id}/agent-settings-status`, which the mock captures as `agent-settings-status`. The unit's local proxy is the plain proxy of phase 25: the phase copies `/etc/plexd/config.yaml` and `/etc/plexd/environment`, or notes that there is none, writes `proxy-secret` and a newline to `/etc/plexd/proxy-password` under `umask 077`, appends the lines below to the environment file, and appends the section below to the config. `trial_timeout: 30s` is the shortest trial the config takes. The delivered proxy is the TLS proxy on port 8446, with the mock's CA as its `ca_bundle` and the password id `0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ea`, for which the phase serves `proxy-secret` through `POST /test/configure-proxy-passwords`. The tunnel counts of `GET /test/proxy` tell the local path from the delivered one.

Each step serves a block with a revision of its own, 64 hexadecimal digits, through the Areas phase's `area_splice`, which nudges plexd into a pull. A report check waits until the mock's `agent_settings_status_count` has grown past a count taken before and the last `agent-settings-status` body matches. A restart stops the unit, takes that count 2 seconds later, runs `systemctl reset-failed plexd` and the restart of phase 23, so no report of the old process counts for the new one, and the phase's five starts never reach the unit's start limit. A journal check reads the lines of the running process since its start, because the phase's Debug lines make the whole journal long. "The path" is the last heartbeat's `control_plane_path`, as in phase 23.

First the live snapshot must serve `agent_settings: null`, and `/var/lib/plexd/agent-settings.json` must not exist. After the phase restarts the unit, within 90 seconds `heartbeat_count` and `state_count` must grow, and the path must read `{"kind":"proxy"}`. The last report must name no revision, carry `accepts: true`, and list the eight keys `log_level`, `heartbeat_interval`, `reconcile_interval`, `proxy`, `uplink_choice`, `discovery_enabled`, `stun_servers` and `ntp_servers` in that order, each `not_delivered`, with `log_level` from `default` at `info` and `proxy` from `local`. The plain proxy must count new tunnels and the TLS proxy none. The journal must hold `starting plexd` with `agent_settings_accepted=true` and `control plane reached through an HTTP proxy` with `proxy=http://e2e:xxxxx@plexd-e2e-mockapi:8445`.

1. **Log level, reconcile interval and STUN servers.** The process must have logged no line at `level=DEBUG`. The block delivers `log_level: debug`, `reconcile_interval_seconds: 10` and `stun_servers: ["plexd-e2e-mockapi:3478"]`, and every later block of the phase carries the same three. Within 90 seconds the report must read all three `applied` from `control_plane`, with the values `debug`, `10s` and `plexd-e2e-mockapi:3478`, and within 60 seconds the same process must log a line at `level=DEBUG`. Within 90 seconds more it must log `STUN binding failed` with `server=plexd-e2e-mockapi:3478` once more than before the delivery: nothing answers on the mock's port 3478, so the line proves endpoint discovery asked the delivered server.
2. **A delivered proxy.** The block adds the TLS proxy. Within 90 seconds the process must log `agent settings path change on trial` with `keys=` naming `proxy` and `timeout=30s`, and within 60 seconds after that `agent settings path change confirmed`. The report must read `proxy` `applied` from `control_plane` beside the two settings of step 1. `proxy_password_count` must have grown by exactly 1, and the TLS proxy must count new tunnels since the delivery and no new refused credentials. Through a heartbeat and two pulls after the confirmation the path must read `{"kind":"proxy"}` and the plain proxy must count no new tunnel. `/var/lib/plexd/agent-settings.json` must name the revision and the password id and have mode 600. Neither the file nor the journal since the start may hold `proxy-secret` or the base64 of `e2e:proxy-secret`, the value of the `Proxy-Authorization` header.
3. **A restart.** Up to the first heartbeat of the new process the plain proxy must count no new tunnel, while the TLS proxy counts new ones: plexd applies the stored proxy before its first request. The new process must log `control plane reached through an HTTP proxy` with `proxy=https://e2e:xxxxx@plexd-e2e-mockapi:8446`, report the stored revision with `log_level` and `proxy` `applied`, and log at Debug. Within 90 seconds it must log `STUN binding failed` with `server=plexd-e2e-mockapi:3478`, and since its start no line with `server=stun.l.google.com:19302`: its first discovery asks the stored list, never the built-in one. `proxy_password_count` must not change through two pulls: plexd takes the password from the stored settings.
4. **A proxy that fails.** `curl` to port 8459 of the mock must exit 7, because nothing listens there. The block delivers that port as the proxy's. Within 90 seconds of the trial line, plexd must log Warn `agent settings path change rolled back` with `keys=` naming `proxy` and `timeout=30s`, at least 29 seconds after the trial line by the `time` values slog wrote. The report must read `proxy` `rolled_back` from `control_plane` with the detail `no state pull succeeded within 30s`. The TLS proxy must count new tunnels since the trial began and the plain proxy none. Through two more pulls the process must log no new trial line: a rolled-back proxy that the block keeps delivering starts no trial.
5. **A block with only a revision.** The block delivers no setting. plexd must log a trial line and a confirmation for its return to the local proxy, and report every key `not_delivered`, with `log_level` from `default` at `info`, `proxy` from `local`, and `stun_servers` from `default` at `stun.l.google.com:19302,stun.cloudflare.com:3478`. The plain proxy must count new tunnels, and the journal since the restart of step 3 may not hold the password.
6. **Pinned and refused.** The phase writes the config with `  pinned: [log_level]` added to the section and serves the block of step 2 under a new revision. The running process applies it, because it read the config before the change. After a restart the report must read `log_level` from `local`, `pinned`, at `info`, with `reconcile_interval` and `proxy` still `applied` from `control_plane`, and through two pulls the process must log no line at `level=DEBUG`. The phase then writes the config with `  accept: false` in place of the `pinned` line and restarts. The new process must log `delivered agent settings refused: agent_settings.accept is false`, and `starting plexd` with `agent_settings_accepted=false`. The report must carry `accepts: false`, read `log_level`, `reconcile_interval`, `proxy` and `stun_servers` `refused` and the other four keys `not_delivered`, name no `control_plane` source, and read `proxy` from `local`. Through a heartbeat and two pulls the plain proxy must count new tunnels and the TLS proxy none, and `/var/lib/plexd/agent-settings.json` must not exist.
7. **Back to the start.** The phase serves `agent_settings: null` and an empty password list, restores the environment file or removes it when there was none, restores the config from its copy, removes the password file, and checks that both files read as before the phase. After a restart the path must read `{"kind":"direct"}` within 90 seconds, and the report must name no revision and read every key `not_delivered`, with `proxy` from `default`. After two pulls no stored settings may exist, and the unit must be active with the process the restart started. The phase ends with `systemctl reset-failed plexd`.

```bash
PLEXD_API=https://mock-api:8444
PLEXD_API_TLS_CA_FILE=/etc/plexd/mock-ca.pem
PLEXD_API_PROXY=http://e2e@plexd-e2e-mockapi:8445
PLEXD_API_PROXY_PASSWORD_FILE=/etc/plexd/proxy-password
```

```yaml
agent_settings:
  trial_timeout: 30s
```

### 27. Time server

The phase checks the [time server](../networking/time-server.md) of the unit's plexd. plexd asks the NTP servers of the delivered `ntp_servers` for the time and answers NTP queries on UDP port 123 of `127.0.0.1`, and on every other address of the host while the pull's `time_server` member marks the node. It says whether it serves with `PUT /v1/nodes/{id}/time-server-status`, which the mock captures as `time-server-status`.

The two servers, `plexd-e2e-ntp-a` and `plexd-e2e-ntp-b`, run the [NTP stub](mock-api-server.md#ntp-stub) of the mock's image on port 123. The first is one hour ahead of the clock all containers share and the second two hours, so an offset names the server plexd follows. They are no part of the control plane, so they keep answering while the phase pauses it. They publish no port on the host: the phase sets them with `POST /test/configure-ntp` and reads their counts with `GET /test/ntp` through `curl` in the systemd container. Before the first step it checks that the live snapshot serves `agent_settings: null` and `time_server: {"serve":false}`, and gives both servers their offsets before a list names them.

The client is `chronyd -Q -t 8 -f /dev/null 'server <address> iburst maxsamples 1'` of the image `plexd-ingress-target:e2e`. It prints `System clock wrong by <n> seconds (ignored)` and never sets the clock, so no container gets `SYS_TIME`. It asks from three views:

| View | Address | Where the client runs |
|------|---------|-----------------------|
| `local` | `127.0.0.1` | A short-lived container in the systemd container's network namespace |
| `eth0` | plexd's address on `plexd-systemd-e2e` | The ingress target of phase 16 |
| `mesh` | plexd's mesh address | The mesh node of phase 18 |

Below, an offset of 3600 or 7200 seconds means that number give or take 2, and "no time" means a client that ran, exited non-zero and printed no offset. A step that wants no time at one view because plexd does not answer there also asks at `local`, side by side, and wants the offset there: a plexd without the time gives none at any view, which would pass for a closed port.

Each delivery serves a block with a revision of its own and the mark together, through the Areas phase's `area_splice`. A report check waits, as in phase 26, until the mock's count of accepted reports has grown past a count taken before and the last body matches; the time server report counts as `time_server_status_count`. A restart is the one of phase 26 and takes that count too. "The same process" means that the unit's `MainPID` did not change. Step 6 of phase 16 set the port floor of the container to 1024, so plexd opens the port through the unit's `CAP_NET_BIND_SERVICE`.

1. **A held port.** `plexd-e2e-ntp-holder` opens `127.0.0.1:123`. The delivery lists `plexd-e2e-ntp-a` by name and marks the node. Within 90 seconds the settings report must read `ntp_servers` `failed` from `default`, without a value and with a detail that starts with `could not open 127.0.0.1:123`. Within 60 seconds the last time server report must be `{"state":"bind_failed"}`.
2. **A free port.** The phase removes the holder. Within the same 75 seconds `ntp_servers` must read `applied` from `control_plane` with the value `plexd-e2e-ntp-a`, and the time server report `serving`, in the same process. plexd takes a port that another program held after two checks at least 15 seconds apart, and checks every 30 seconds and with every pull.
3. **The time of server a.** Within 30 seconds `local` and `eth0` must give 3600 seconds. The phase reads server a's query count, runs five clients at `eth0` at once, and reads it again. All five must get 3600 seconds, and the count may grow by at most 1: plexd answers from its own estimate and relays no query. The one is plexd's own, which it sends every 64 seconds.
4. **A silent server and a new list.** Server a drops every query. Once it has counted another one of plexd, within 75 seconds, and the 2 seconds plexd waits for an answer are over, `local` must still give 3600 seconds. The delivery then lists server b by its address. Within 90 seconds the settings report must carry the new list, and within 60 seconds all three views must give 7200 seconds, in the same process.
5. **The Policy.** The phase serves a Policy whose one rule allows TCP port 443 and waits up to 60 seconds for `policy ruleset applied` with its revision, `0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0cb`. `mesh`, which got the time in step 4, must get no time while `local` gives 7200 seconds. A Policy that allows UDP port 123 between the mesh addresses, revision `...a0cc`, must bring 7200 seconds back at `mesh` within 30 seconds. The Policy from before the phase then goes back.
6. **A restart without the control plane.** Within 30 seconds `/var/lib/plexd/agent-settings.json` must hold the list and `/var/lib/plexd/desired-state.json` `"time_server":{"serve":true}`. The phase stops the unit, pauses the mock and starts the unit. Within 60 seconds `local` and `eth0` must give 7200 seconds, and the new process may not have logged `reconciliation cycle completed`: plexd serves from the two stored files before a pull succeeded. The phase then unpauses the mock.
7. **No answering server.** Server b drops every query, and the unit restarts. Within 60 seconds the report must read `unsynchronised`, and `local` and `eth0` must get no time. The report proves that the ports are open, so the clients miss the time and not the listener.
8. **The mark goes.** Server b answers again. The delivery lists it by its name, which is a new entry that plexd asks at once, and serves `{"serve":false}`. Once the settings report carries the new list and `local` gives 7200 seconds, `eth0` must get no time while `local` still gives it. `time_server_status_count` must then stand still for at least 35 seconds with a heartbeat in between, longer than the 30-second heartbeat interval that paces the report, and the journal must hold no `time server status: send failed`, which a refused report would leave.
9. **The local switch.** The phase copies `/etc/plexd/config.yaml`, appends `time_server.enabled: false`, delivers the mark again and restarts the unit. Within 60 seconds the report must read `opted_out`, and `eth0` must get no time while `local` gives 7200 seconds.
10. **A block without the key.** The delivery carries only a revision, and the mark stays. Within 90 seconds the report must read `ntp_servers` `not_delivered` from `default` without a value, and `plexd-e2e-ntp-holder` must open `127.0.0.1:123` at its first try. The phase removes the holder, restores the config from its copy and restarts the unit. Within 60 seconds the time server report must read `no_ntp_servers`.
11. **Back to the start.** The phase serves `agent_settings: null` and `{"serve":false}`, because plexd keeps the mark it holds for a `null` member, and waits up to 60 seconds until `/var/lib/plexd/desired-state.json` holds `"time_server":{"serve":false}`. It stops the unit, removes `/var/lib/plexd/agent-settings.json`, which the block of step 10 left with its revision, and starts the unit. Within 90 seconds the settings report must name no revision and read all eight keys `not_delivered`, and the file may not exist. The unit must be active with the process the restart started. The phase ends with `systemctl reset-failed plexd` and removes the two NTP servers.

The phase starts the unit five times, in steps 6, 7, 9, 10 and 11, and runs `systemctl reset-failed plexd` before each start, because the unit allows 5 starts in 60 seconds.

### 28. Custom CA for the control plane

The phase runs `plexd join` ten times as root through `docker exec` in the systemd container, outside the unit, against `https://plexd-e2e-mockapi:8444`, the mock's TLS listener for the control plane API, except for case 10. Its leaf names `mock-api`, `localhost` and `plexd-e2e-mockapi`, the mock's CA signed it, and no trust store of the container holds that CA. Each run works in `/tmp/plexd-ca-join/<case>` with a `config.yaml` of the shape below, whose `api` section each case changes, and its own copy of the bootstrap token of phase 5, because a join that registers removes the token file it read. The phase reads `registration_count` from `GET /test/assertions` before and after each run. It redirects the run's stdout and stderr to two files on the host, with no pipe after the command, so the exit code it records is the one of `plexd join`.

```yaml
data_dir: /tmp/plexd-ca-join/<case>/data
api:
  base_url: https://plexd-e2e-mockapi:8444
  tls_ca_file: /etc/plexd/mock-ca.pem
registration:
  project_id: 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0
  resource_handle: e2e-systemd-ca-join
  max_retry_duration: 5s
```

1. **Control.** Without `tls_ca_file`, join must exit non-zero, its stderr must contain `x509: certificate signed by unknown authority`, and `registration_count` must not change. The case proves that plexd trusts the mock's CA through the file alone. Registration retries the failed handshake until `max_retry_duration` ends it after 5 seconds.
2. **A missing file.** With `tls_ca_file: /etc/plexd/missing-ca.pem`, join must exit non-zero, one line of its stderr must contain both `plexd join: create client: api: config: tls_ca_file:` and `/etc/plexd/missing-ca.pem`, and `registration_count` must not change: join stops when it builds its client, before any request.
3. **Both options.** With the CA file and `tls_insecure_skip_verify: true`, join must exit non-zero and its stderr must contain `tls_ca_file and tls_insecure_skip_verify are mutually exclusive`.
4. **The CA file.** With the CA file alone, join must exit `0`, its stdout must contain `node_id:`, and `registration_count` must grow by exactly 1.

Cases 5 to 10 pin keys with `CA_PIN`, the pin of the mock's CA that phase 25 computed, and `47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=`, the pin of empty input, which names no key. A case that must register has to exit `0`, print `node_id:`, and raise `registration_count` by exactly 1. A case that must fail has to exit non-zero, carry the message in one line of its stderr, and leave `registration_count` unchanged.

5. **`pin-ca`.** With the CA file and `pinned_keys: ["<CA_PIN>"]`, join must register.
6. **`pin-wrong`.** With the CA file and the pin of empty input in `pinned_keys`, join must fail the handshake with `no certificate in the control plane's verified chain has a pinned key`.
7. **`pin-env`.** With the CA file, no `pinned_keys` line and `PLEXD_API_PINNED_KEYS=<CA_PIN>` in the environment of the `docker exec`, join must register.
8. **`pin-env-wrong`.** With the CA file, `pinned_keys: ["<CA_PIN>"]` and the pin of empty input in `PLEXD_API_PINNED_KEYS`, join must fail as `pin-wrong` does: the variable replaces the file's list.
9. **`pin-skip-verify`.** With `pinned_keys: ["<CA_PIN>"]`, `tls_insecure_skip_verify: true` and no CA file, join must fail with `pinned_keys and tls_insecure_skip_verify are mutually exclusive` before any request.
10. **`pin-http`.** With `base_url: http://plexd-e2e-mockapi:8080`, `pinned_keys: ["<CA_PIN>"]` and no CA file, join must fail with `pinned_keys need an https base_url` before any request.

The phase then removes `/tmp/plexd-ca-join` and the files on the host, those of phase 25 included. Like the joins of phase 25, its registrations replace the public key the mock compares key rotations against, so the joins of both phases come after every phase that runs the unit but phases 26, 27 and 29, which are unaffected for the reason phase 25 gives. Every phase but 23, 24, 25, 26 and 28 reaches the control plane over plain HTTP on port 8080.

### 29. Upgrade under the generated unit

The phase runs `service.upgrade` under the units `plexd install` writes. plexd's unit keeps `/usr` read-only, so plexd stages the release in `/var/lib/plexd/upgrade` and starts `plexd-upgrade-helper.service`, which verifies the bundle again and replaces `/usr/local/bin/plexd` (see [Upgrade helper unit](../deployment/bare-metal-packaging.md#upgrade-helper-unit)). The release is the mock's `v9.9.9`, the signed fixture `test/e2e/mockapi/testdata/fixture.bin`, which the `upgrade` section of `config.yaml` trusts. The fixture is 109 bytes of text and no executable, so the phase proves the replacement and the restart, not that plexd comes back on a new binary, and it restores the built binary before it reads the Execution's end. It runs last because it replaces the binary; the restored binary serves phase 30. Each dispatch splices one `service.upgrade` entry with `version` `v9.9.9` and the fixture's SHA-256 as `checksum` into the live snapshot and nudges plexd, as the executions phase does, after it read `execution_callback_count`.

1. **Baseline.** After `systemctl reset-failed plexd`, `systemctl is-active plexd` must print `active`. The phase records the unit's `MainPID`, the SHA-256 of `/usr/local/bin/plexd` (the built binary) and that of `fixture.bin`, which must differ.
2. **Grants.** `systemctl show -p ReadWritePaths --value plexd` must not contain `/usr/local/bin`, and `systemctl cat plexd-upgrade-helper.service` must exit 0.
3. **A host without the helper unit.** The phase moves `/etc/systemd/system/plexd-upgrade-helper.service` to `/root/`, runs `systemctl daemon-reload` and dispatches `exec-e2e-systemd-upgrade-000`. Within 60 s `execution_callback_count` must grow by 3, and the last callback must have `status` `failed` and an `error` that contains `create temp file` and `read-only file system`: plexd fell back to the in-place replacement, which the unit refuses. The binary must keep its SHA-256. The phase moves the unit back and runs `systemctl daemon-reload`; the `MainPID` must be unchanged, so plexd was not restarted and reads the unit's presence on every run. This step is the failure every upgrade under the unit had before the helper.
4. **A stage nobody signed.** As the container's root, outside the unit, the phase creates `/var/lib/plexd/upgrade` with mode 0700, writes `not a release` to its `plexd`, and fetches the fixture's bundle into its `plexd.sigstore.json` with `curl`. `systemctl start plexd-upgrade-helper.service` must exit non-zero, the binary must keep its SHA-256, the helper unit's journal must contain `staged release refused` within 15 s, and the stage directory must be empty.
5. **Dispatch.** With the helper unit in place, the phase dispatches `exec-e2e-systemd-upgrade-001`.
6. **Replaced.** Within 60 s the SHA-256 of `/usr/local/bin/plexd` must equal the fixture's. `stat -c '%a %U'` must print `755 root`, the helper unit's journal since the dispatch must contain `staged release installed` with `sha256=<fixture SHA-256>`, the stage directory must be empty, and `/usr/local/bin` must hold no `.plexd-upgrade-*` file.
7. **Restarted.** Within 60 s the unit's `MainPID` must differ from the baseline's. systemd cannot run the fixture, so the unit fails with `status=203/EXEC` until its start limit; the step asserts only the changed `MainPID`, which holds whatever state the unit reaches. `journalctl -u plexd` since the dispatch must not name `SIGKILL`: the old process stopped on the restart's SIGTERM.
8. **Restore.** `systemctl stop plexd`, a copy of `/opt/plexd-binary` over `/usr/local/bin/plexd` with mode 0755, `systemctl reset-failed plexd` and `systemctl start plexd`. Within 60 s `is-active` must print `active` and `heartbeat_count` must grow, and the binary must have the built SHA-256 again.
9. **Terminal callback.** Within 90 s `execution_callback_count` must be at least 3 above its value before step 5, and the last callback must end the way plexsphere's own scenario accepts for an upgrade that restarts plexd (`upgrade_accepted` in `tests/e2e/mesh/agent-settings-upgrade-systemd/run.sh` of plexsphere/plexsphere): `status` `cancelled`, when the old process reported the stop; `status` `failed` with `error` `execution lost to an agent restart`, when the restored process reported the run lost; or `status` `failed` with no `error` and an output whose `status` is `upgraded_restart_failed`, when the old process saw `systemctl` die first. `succeeded` fails the step. The phase then sets `executions` to an empty list in the snapshot and runs `systemctl reset-failed plexd`, so its starts do not count toward the unit's start limit.

### 30. Shutdown verification

Stops the service with `systemctl stop plexd`, verifies `inactive` state and exit code 0, checks `journalctl -u plexd` for absence of crash indicators (`core dumped`, `segfault`, `SIGABRT`, `SIGKILL`), and verifies the shutdown message was logged. The crash check leaves out the lines `plexd.service: Sent signal SIGKILL to main process <pid> (plexd) on client request.` with which systemd records the deliberate kills of step 7 of phase 18 and step 7 of phase 19, and checks every other line. It runs with the opt-out of phase 15, the bridge mode and environment file of phase 16, the ingress and desktop relay opt-outs of phase 17, the user access opt-out of phase 18 and the site-to-site opt-out of phase 19 in place, so it stops a bridge that opts out of public ingress, of the desktop relay, of user access and of site-to-site tunnels.

### 31. Cleanup

The `cleanup` function runs on `EXIT` trap (both success and failure). It unpauses the mock API if a phase left it paused, prints diagnostics on failure, then removes the thirteen containers and the Docker network.

## Assertion Logic

The test polls `GET http://localhost:18080/test/assertions` which returns JSON counters:

```json
{
  "registration_count": 1,
  "heartbeat_count": 1,
  "state_count": 1,
  "capabilities_count": 1,
  "metrics_count": 1,
  "logs_count": 1,
  "audit_count": 1,
  "local_metrics_count": 1,
  "local_logs_count": 1,
  "local_audit_count": 1
}
```

The test passes when all seven platform counters are >= 1 (initial assertions), and separately verifies that all three local endpoint counters are >= 1 (Phase 11):

| Counter | Meaning |
|---------|---------|
| `registration_count` | plexd called `POST /v1/register` |
| `heartbeat_count` | plexd called `POST /v1/nodes/{id}/heartbeat` |
| `state_count` | plexd called `GET /v1/nodes/{id}/state` |
| `capabilities_count` | plexd called `PUT /v1/nodes/{id}/capabilities` |
| `metrics_count` | plexd called `POST /v1/nodes/{id}/metrics` |
| `logs_count` | plexd called `POST /v1/nodes/{id}/logs` |
| `audit_count` | plexd called `POST /v1/nodes/{id}/audit` |
| `local_metrics_count` | plexd sent metrics to `POST /local/metrics` (TLS) |
| `local_logs_count` | plexd sent logs to `POST /local/logs` (TLS) |
| `local_audit_count` | plexd sent audit to `POST /local/audit` (TLS) |

## plexd Configuration

The config is written directly into the container (not via the installer script):

```yaml
api:
  base_url: http://plexd-e2e-mockapi:8080
registration:
  data_dir: /var/lib/plexd
node_api:
  data_dir: /var/lib/plexd
heartbeat:
  node_id: e2e-systemd-node
metrics:
  enabled: true
  collect_interval: 5s
  report_interval: 10s
  local_endpoint:
    url: https://plexd-e2e-mockapi:8443/local/metrics
    secret_key: local-bearer-token
    tls_ca_file: /etc/plexd/mock-ca.pem
log_fwd:
  enabled: true
  collect_interval: 5s
  report_interval: 10s
  file_patterns:
    - "/var/log/plexd/*.log"
  local_endpoint:
    url: https://plexd-e2e-mockapi:8443/local/logs
    secret_key: local-bearer-token
    tls_ca_file: /etc/plexd/mock-ca.pem
audit_fwd:
  enabled: true
  collect_interval: 5s
  report_interval: 10s
  local_endpoint:
    url: https://plexd-e2e-mockapi:8443/local/audit
    secret_key: local-bearer-token
    tls_ca_file: /etc/plexd/mock-ca.pem

upgrade:
  release_base_url: http://plexd-e2e-mockapi:8080/releases
  signing_identity_regexp: '^https://github\.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/\.github/workflows/extremely-dangerous-oidc-beacon\.yml@refs/heads/main$'
  signing_issuer: "https://token.actions.githubusercontent.com"
```

The `upgrade` section trusts the identity that signed the mock's release fixture, as the Docker suite's configuration does, so the fixture verifies for plexd and for the upgrade helper of phase 29, which reads the same file.

The bootstrap token is written to `/etc/plexd/bootstrap-token` (mode 0600) before the service starts, and the mock's CA to `/etc/plexd/mock-ca.pem` (mode 0644) before the config. No environment file exists until phase 16 writes `/etc/plexd/environment` with `SSL_CERT_FILE=/etc/plexd/pebble.minica.pem`, which the unit reads through `EnvironmentFile=-/etc/plexd/environment`. Phase 23 appends `PLEXD_API` and `PLEXD_API_TLS_CA_FILE` to that file and restores it at its end, phase 24 appends the same two lines and restores the file at its end, phase 25 appends its proxy variables and `PLEXD_API_PINNED_KEYS` for its first part and then restores it, and phase 26 appends `PLEXD_API`, `PLEXD_API_TLS_CA_FILE`, `PLEXD_API_PROXY` and `PLEXD_API_PROXY_PASSWORD_FILE` and restores the file at its end. Phase 24 also rewrites `/etc/resolv.conf` in place for its first three steps and restores it from a copy.

The config sets no `dns` key, so the mesh DNS resolver runs with its defaults, enabled on port 5354, until phase 15 appends:

```yaml
dns:
  enabled: false
```

It sets no `mode` key either, so plexd runs as a node until phase 16 appends the bridge block shown there. Phases 16 to 19 append their opt-outs to that block, as phase 16 lists them, and from the end of phase 17 on it carries `  ingress_enabled: false` and `  desktop_relay_enabled: false`. It sets no `policy` key, so the guard opens the host firewall on its default until step 5c of phase 20 appends:

```yaml
policy:
  open_host_firewall: false
```

Step 5e of the same phase removes the block again. Step 2 of phase 22 appends the `uplink` block shown there, step 11 appends `  announce: false` to it, and step 13 removes the eight lines. Step 1 of phase 23 inserts an `uplinks` line under `api:`, and step 5 restores the file. Step 3 of phase 24 inserts an `uplinks` line under `api:` too, and step 4 restores the file from a copy. Phase 26 appends the `agent_settings` section shown there, step 6 writes it with `pinned: [log_level]` and then with `accept: false`, and step 7 restores the file from a copy. Step 9 of phase 27 appends:

```yaml
time_server:
  enabled: false
```

Step 10 of the same phase restores the file from a copy.

## Configuration Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `TIMEOUT` | `60` | Assertion polling timeout in seconds |

## Usage

```bash
make test-e2e-systemd
```

Or directly:

```bash
bash test/e2e/systemd/test.sh
```

Override configuration:

```bash
TIMEOUT=120 make test-e2e-systemd
```

### Prerequisites

- Docker
- `curl` and `jq` on the host
- Kernel WireGuard on the host: the mesh DNS phase needs `plexd0`, which plexd creates in the container's network namespace, the desktop relay phase needs the relay peer's `wg0`, the user access phase needs the provider's interface and the `wg0` of the mesh node and of the device, the site-to-site phase the tunnel's interface and the site's `wg0`, and the time server phase the mesh node's `wg0`, over which a peer asks for the time

## Debugging Failures

**systemd does not boot inside the container:**

The container requires `--privileged`, `--cgroupns=host`, and cgroup volume mounts. Verify the host supports cgroup v2:

```bash
mount | grep cgroup2
```

**plexd service fails to start:**

```bash
docker exec plexd-e2e-systemd journalctl -u plexd --no-pager
docker exec plexd-e2e-systemd systemctl status plexd
```

Common causes:
- Binary not executable — check that `chmod +x` was applied to `/usr/local/bin/plexd`.
- Config YAML parse error — field names must use snake_case YAML tags (e.g. `base_url`, not `baseurl`).
- Missing bootstrap token — `/etc/plexd/bootstrap-token` must hold the token before the service starts.

**Assertions not met (counters stay at 0):**

```bash
docker logs plexd-e2e-mockapi
docker exec plexd-e2e-systemd journalctl -u plexd --no-pager -n 100
```

Common causes:
- Network connectivity — both containers must be on the `plexd-systemd-e2e` bridge network.
- mock-api not ready — the script polls `/v1/health` for readiness but the health timeout may be too short.

**A mesh name does not resolve:**

```bash
docker exec plexd-e2e-systemd resolvectl status plexd0
docker exec plexd-e2e-systemd resolvectl query peer-1.app.e2e.internal
docker exec plexd-e2e-systemd journalctl -u plexd --no-pager | grep -E 'mesh dns|component=meshdns|dns block|PLEXD_DNS_ENABLED'
```

Run these in the container only. On a host that is itself a Node, `resolvectl` without `docker exec` talks to the host's systemd-resolved.

Common causes:
- No `plexd0`: WireGuard did not come up, and plexd logs `wireguard unavailable, mesh dns not started`.
- No `DNS Servers:` line on `plexd0`: look for `mesh dns not registered, systemd-resolved is not usable` or `mesh dns registration failed` in the journal; `systemctl status systemd-resolved dbus` shows whether both run.
- `Current Scopes: none` on `plexd0` beside the server: systemd-resolved holds no address of the link, so it sends the mesh names to its other servers. Step 7 of phase 13 reports it under the tag `dns-move` or `dns-move-back` when a move did not end with the announcement of the new address (see [Replacing the address on each platform](../networking/wireguard.md#replacing-the-address-on-each-platform)).

**An ingress probe fails:**

```bash
docker exec plexd-e2e-systemd journalctl -u plexd --no-pager | grep -E 'ingress|bridge|acme'
docker exec plexd-e2e-ingress-target ss -ltn
docker exec plexd-e2e-systemd curl -sS --cacert /etc/plexd/pebble.minica.pem https://pebble:14000/dir
docker exec plexd-e2e-systemd ls -la /var/lib/plexd/acme
docker logs plexd-e2e-pebble
```

Common causes:
- plexd restarts in a loop after the bridge block: `plexd up: bridge setup` in the journal names the failing step, usually the forwarding sysctl or the route for `access_subnets` on `eth0`.
- `bridge: ingress: listen failed` with `hint="ports below 1024 need CAP_NET_BIND_SERVICE"`: the unit in the container lacks the capability.
- `ingress certificate not loaded` with `reason=certificate_fetch_failed` for `secret=tls-term`: the mock serves another version of the Secret than the inventory lists, or none, because the last `POST /test/configure-secrets` set another one.
- `bridge: acme: obtain certificate failed`: its `error` names the failing ACME request. When the `curl` above fails, plexd cannot reach or trust the directory either. When Pebble's log shows a failed validation, it did not reach port 443 of the bridge under `acme.ingress.e2e.test`, which `--add-host` maps to the address of `plexd-e2e-systemd`.
- `ingress rule not served` with `slug=tls-acme` before step 14: `reason=acme_directory_not_allowed` means the block's `directory_url` is not an entry of `bridge.acme_directory_urls`.
- In step 21 the session or the request with the client's certificate reads nothing: a reason under `client_refusals` of the rule's entry, which arrives with the next repeat of the report, names the check the certificate failed, such as `unknown_authority` for a leaf the bundle's CA did not sign and `certificate_invalid` for a leaf whose `extendedKeyUsage` leaves out `clientAuth`, such as `serverAuth` alone; a leaf without the extension is admitted (see [Client Certificates](../bridge/public-ingress.md#client-certificates)). The journal runs at Info, so it holds no `ingress client refused` line.

**No `ingress status: reported` line:**

```bash
docker exec plexd-e2e-systemd journalctl -u plexd --no-pager | grep -E 'ingress status|public ingress|bridge subsystem initialized'
curl -sS http://localhost:18080/test/last-request/ingress-status
curl -sS http://localhost:18080/test/assertions | jq .ingress_status_count
```

Common causes:
- No `ingress status: reporter started` line either: plexd does not run in bridge mode, so it starts no reporter. `bridge subsystem initialized` is missing too, and `plexd up: bridge setup` names the failing step.
- `ingress status: control plane does not accept ingress status reports, retrying every interval` with `status=404`: the mock image has no `ingress-status` route, so its router answers `404`. Rebuild the mock image.
- `ingress status: send failed` with `malformed_ingress_status` in its `error`: the mock refused the body. `GET /test/last-request/ingress-status` returns what plexd sent. From step 21 on, an entry with `client_auth_enforced` or `client_refusals` that the mock refuses as an unknown member means the mock image predates the two members. Rebuild the mock image.
- `ingress status: reported` with the wrong `state`: `state=opted_out` before step 24 means `/etc/plexd/config.yaml` already sets `ingress_enabled: false`, and `state=enabled` after it means the appended line did not join the bridge block.
- `ingress status: send failed` with `invalid_ingress_status` in its `error`: the entries break a rule that ties members together, such as a repeated `id` or a member sent beside a facet that does not call for it. The `detail` names the entry by index.

**A rule entry that does not read as expected:**

```bash
curl -sS http://localhost:18080/test/last-request/ingress-status | jq .
docker exec plexd-e2e-systemd journalctl -u plexd --no-pager | grep -E 'ingress status|dial target failed|policy ruleset applied'
```

Common causes:
- The report still reads the entry of an earlier step: on-change reports go out at most once per 5 s, and the check polls for 60 s. A report that never follows means the change did not reach the manager; the journal lines of the step tell.
- No `client_refusals` in step 21: a refusal sends no report by itself and rides the next repeat, at most 30 seconds later. A repeat without them means the probes without a certificate did not reach the rule's handshake: `openssl s_client` from the target container ends with a TLS alert for a refused client, and with a failed connect for a port that does not answer.
- `mesh` reads `dial_reason` `policy_denied` under the fixture's policy in step 17: the fixture's policy is not the one the node holds. `policy ruleset applied` names the revision it applied.
- `mesh` never reads `policy_denied` after the policy change: no `policy ruleset applied` for the new revision means the pull did not reach the node or the policy did not apply. With the line present, the dial did not leave from the mesh address: `docker exec plexd-e2e-systemd ip route get 10.99.0.2` must name `plexd0` and `src 10.99.0.1`.

**A desktop relay step fails:**

```bash
curl -sS http://localhost:18080/test/last-request/desktop-relay-status | jq .
curl -sS http://localhost:18080/test/assertions | jq .desktop_relay_status_count
docker exec plexd-e2e-systemd journalctl -u plexd --no-pager | grep -E 'desktop relay|bridge subsystem initialized|public ingress|policy ruleset applied'
docker run --rm --network container:plexd-e2e-systemd --cap-add NET_ADMIN plexd-ingress-target:e2e ss -lun
docker run --rm --network container:plexd-e2e-systemd --cap-add NET_ADMIN plexd-ingress-target:e2e nft list chain inet plexd plexd-mesh-output
docker exec plexd-e2e-relay-peer wg show wg0
```

Common causes:
- No `desktop relay: serving over udp` line in step 1: `bridge subsystem initialized` with `desktop_relay=false` means the config already carries `desktop_relay_enabled: false`, and `desktop relay: udp bind failed` names the error of a bind that another socket on UDP 3478, which `ss -lun` lists, can cause.
- No report arrives, and the journal holds `desktop relay status: control plane does not accept desktop relay status reports, retrying every interval` with `status=404`: the mock image has no `desktop-relay-status` route. Rebuild the mock image.
- `desktop relay status: send failed` with `malformed_desktop_relay_status_request` or `invalid_desktop_relay_status` in its `error`: the mock refused the body (see [`PUT /v1/nodes/{id}/desktop-relay-status`](mock-api-server.md#put-v1-nodes-id-desktop-relay-status)). `GET /test/last-request/desktop-relay-status` returns what plexd sent.
- turnprobe prints `allocate refused:` or `permission for ... refused on relayed address`: the relay answered the request with an error response, and its Debug lines `desktop relay: request refused`, `desktop relay: allocation refused` and `desktop relay: permission refused` name the reason, with `PLEXD_LOG_LEVEL=debug` in the environment file. The target `...a0b1` must be a peer of the last pull, at `10.99.0.2`. `allocate failed:` or `permission for ... failed` means that the request got no error response, such as no answer within the probe's `-timeout`.
- `tls` stays `certificate_not_ready` in step 2: `desktop relay: certificate order failed` names the failing ACME request. Pebble's log shows whether it validated `relay.ingress.e2e.test` on port 443 of the bridge, which its `--add-host` names. With `acme_not_issued` and no such line, `desktop relay: tls host refused, the relay serves udp alone` names a host of one label, which the relay does not claim and orders no certificate for.
- The report carries no `tls` member in step 2: `desktop relay: tls host refused, the relay serves udp alone` names a host that the claim refused and that is no host of one label, such as a wildcard. The relay then counts the block as none and serves over UDP alone.
- `[pinhole]` sees no `10.99.0.2` in `plexd-mesh-output` while the probe's allocation lives: the Warn `desktop relay: pinhole not opened` names the error.
- `[deny]` reads the echo back from another socket of the bridge: the node does not hold the `null` policy, which `policy ruleset applied` with `revision_id=""` and `rules=0` shows.

**A user access step fails:**

```bash
curl -sS http://localhost:18080/test/last-request/user-access-status | jq .
docker exec plexd-e2e-systemd journalctl -u plexd --no-pager | grep -E 'user access|access interface|mesh source rewrite'
docker run --rm --network container:plexd-e2e-systemd --cap-add NET_ADMIN plexd-ingress-target:e2e wg show
docker run --rm --network container:plexd-e2e-systemd --cap-add NET_ADMIN plexd-ingress-target:e2e nft list table ip plexd-mss
docker exec plexd-e2e-device wg show wg0
docker exec plexd-e2e-meshnode cat /tmp/listen.log
```

Common causes:
- The report shows the provider `down`: its `reason` names the step that failed (see [Reasons](../bridge/user-access-integration.md#reasons)), and the `user access provider down` line carries the error.
- The probe fails although the provider is `up`: the peer key `wg show wg0` lists on the device must equal the report's `public_key`, which a restart or a kill must not change, and the mesh node's `wg show wg0` must list a recent handshake with `plexd0`.
- An `[mss-clamp]` check fails: a missing table or journal line goes with a `wireguard: forwarded tcp mss clamp failed` warning in the journal, which names the error. A counter that did not rise means the `oifname "plexd0"` rule did not lower the device's MSS of 1460, although the probe passed through the bridge; the failure message prints what `nft` listed.

**A site-to-site step fails:**

```bash
curl -sS http://localhost:18080/test/last-request/site-to-site-status | jq .
docker exec plexd-e2e-systemd journalctl -u plexd --no-pager | grep -E 'site-to-site|tunnel interface|mesh source rewrite'
docker run --rm --network container:plexd-e2e-systemd --cap-add NET_ADMIN plexd-ingress-target:e2e wg show
docker exec plexd-e2e-site wg show wg0
docker exec plexd-e2e-meshnode wg show wg0
```

Common causes:
- The report shows the tunnel `down`: its `reason` names the step that failed (see [Site-to-Site VPN](../bridge/site-to-site-vpn.md)), and the `site-to-site tunnel down` line carries the error.
- The tunnel is `up` but `established` stays false: the peer key `wg show wg0` lists on the site must equal the report's `public_key`, which a restart or a kill must not change, and the site's endpoint must name the bridge's address and the tunnel's `listen_port`.
- The site's probe fails although `established` is true: the mesh node must allow `10.40.0.0/16` from the bridge and route it through its `wg0`, and the bridge must route `10.40.0.0/16` through the tunnel's interface.

**An Area step fails:**

```bash
docker exec plexd-e2e-systemd journalctl -u plexd --no-pager | grep -E 'area route|area prefix|area forwarding|host firewall'
docker run --rm --network container:plexd-e2e-systemd --cap-add NET_ADMIN plexd-ingress-target:e2e nft list chain inet plexd plexd-mesh-forward
docker run --rm --network container:plexd-e2e-systemd --cap-add NET_ADMIN plexd-ingress-target:e2e wg show plexd0 allowed-ips
docker run --rm --network container:plexd-e2e-systemd --cap-add NET_ADMIN plexd-ingress-target:e2e nft list table ip filter
curl -sS http://localhost:18080/test/last-request/heartbeat | jq .forwarding_blocked
docker exec plexd-e2e-area wg show wg0
```

Common causes:
- The heartbeat lacks `area_forwarding`: the journal names why with `area forwarding disabled by wireguard.area_forwarding`, `area forwarding unavailable, the forwarding switch of the mesh interface cannot be written`, or, after the feature was declared, `area forwarding withdrawn, the forwarding switch of the mesh interface cannot be written`.
- The probe fails under `border: true`: `wg show plexd0 allowed-ips` must list `10.62.0.0/16` on the area node's key, the chain must hold the transit accept, the mesh node must route `10.62.0.0/16` through its `wg0`, and the area node must allow `10.99.0.3/32` from the bridge. See [Traffic to another Area does not arrive](../../guide/troubleshooting.md#traffic-to-another-area-does-not-arrive).
- A `hostfw-` step fails: `nft list table ip filter` shows which `plexd forward` accepts the guard holds, and the journal's `host firewall` lines name each accept it inserted or removed, each direction it reports, and a check or a change watch that failed. A heartbeat body that lacks the expected `forwarding_blocked` prints in the failure message; `GET /test/last-request/heartbeat` returns the last one.

**A discovery step fails:**

```bash
curl -sS http://localhost:18080/test/dnssd | jq .
curl -sS http://localhost:18080/test/mdns-browse | jq .
curl -sS http://localhost:18080/test/proxy | jq .uplink_standins
docker exec plexd-e2e-systemd cat /etc/resolv.conf
docker exec plexd-e2e-systemd journalctl -u plexd --no-pager | grep -E 'uplink discovery|control plane path|mDNS'
```

Common causes:
- No `uplink discovery found uplink Nodes` line in step 1 or 4: discovery runs only with an `https` base URL, so `/etc/plexd/environment` must carry `PLEXD_API=https://mock-api:8444`, and at most once a minute. In step 1 `/etc/resolv.conf` must name the mock's address and `search site.e2e`, and the stub's counts must grow; `uplink discovery found no uplink Node` with `domains=0` means plexd read no search domain. The Debug lines of [Discovery Log Lines](../networking/uplink-node.md#discovery-log-lines) name a skipped record or a failed query, with `PLEXD_LOG_LEVEL=debug` in the environment file.
- Step 4, or step 2 of phase 22, finds no mDNS record: `GET /test/mdns-browse` must list stand-in `m`, or the unit's plexd in phase 22. `docker logs plexd-e2e-mockapi` holds `uplink: mDNS responder cannot listen` when stand-in `m` could not open UDP port 5353, and the unit's journal the same line when plexd could not.
- Step 2 sees tunnels at stand-in `e`: plexd sent a key to a listener whose fingerprint no entry pins.

**An agent settings step fails:**

```bash
curl -sS http://localhost:18080/test/last-request/agent-settings-status | jq .
curl -sS http://localhost:18080/test/assertions | jq '{agent_settings_status_count, proxy_password_count}'
curl -sS http://localhost:18080/test/proxy | jq '{plain, tls}'
docker exec plexd-e2e-systemd cat /var/lib/plexd/agent-settings.json
docker exec plexd-e2e-systemd journalctl -u plexd --no-pager | grep -E 'agent settings|HTTP proxy|starting plexd'
```

Common causes:
- The report the step waits for never arrives in step 2 or 5: plexd sends no report while a path change is on trial, so the journal must hold `agent settings path change confirmed` or `agent settings path change rolled back` first.
- Step 2 shows refused credentials at the TLS proxy: the mock must serve `proxy-secret` for the password id, and `proxy_password_count` shows whether plexd asked for it.
- Step 4 sees no rollback within 90 seconds, or a detail that names `2m0s`: the config must carry `trial_timeout: 30s` under `agent_settings:`, because the default trial lasts 2 minutes.
- Step 6 still logs at Debug: plexd reads `pinned` at start, so the config must carry it before the restart.

**A time server step fails:**

```bash
curl -sS http://localhost:18080/test/last-request/agent-settings-status | jq '.settings[] | select(.key == "ntp_servers")'
curl -sS http://localhost:18080/test/last-request/time-server-status
curl -sS http://localhost:18080/test/assertions | jq '{time_server_status_count, agent_settings_status_count}'
docker exec plexd-e2e-systemd curl -sS http://plexd-e2e-ntp-a:8080/test/ntp
docker exec plexd-e2e-systemd curl -sS http://plexd-e2e-ntp-b:8080/test/ntp
docker run --rm --network container:plexd-e2e-systemd plexd-ingress-target:e2e ss -lun
docker exec plexd-e2e-systemd journalctl -u plexd --no-pager | grep -E 'time server|delivered agent setting not applied'
```

Common causes:
- `ntp_servers` stays `failed` in step 2 with `address already in use`: `ss -lun` must list no `127.0.0.1:123` once the holder is gone.
- `ntp_servers` reads `failed` with `permission denied`: the unit in the container lacks `CAP_NET_BIND_SERVICE`.
- A client gets no time while the settings report reads `applied`: the journal's `time server: server gives no time` names the server and the reason. A stub whose `queries` does not grow never got the query; one whose `queries` grows without an answer still drops, because the last `POST /test/configure-ntp` set `drop`.
- The offset reads about 0: the last `POST /test/configure-ntp` left out `offset_seconds`, which resets it.
- `eth0` or `mesh` gets no time while `local` does: the node holds no mark, which `time server: mark changed` shows, or `time server: port not opened` names the address. For `mesh`, `policy ruleset applied` names the Policy the node holds.
- Step 6 gets no time: `/var/lib/plexd/agent-settings.json` must hold the list and `/var/lib/plexd/desired-state.json` the mark before the restart. `stored agent settings not restored` and `stored time server mark not read` name what plexd could not use.
- The report stays `no_ntp_servers` where a step wants another state: no list is in force, and the settings report says why.

**The upgrade phase fails:**

```bash
docker exec plexd-e2e-systemd journalctl -u plexd-upgrade-helper.service --no-pager
docker exec plexd-e2e-systemd systemctl status plexd-upgrade-helper.service
docker exec plexd-e2e-systemd ls -la /var/lib/plexd/upgrade /usr/local/bin
```

The helper's journal holds its `Error:` line or its `staged release installed` line. A step 3 that does not fail with `read-only file system` means plexd's unit grants it write access to `/usr/local/bin`; a step 6 that times out with the helper's `staged release refused` means the `upgrade` section of `config.yaml` does not trust the fixture's signer.

**Leftover containers from previous run:**

The script performs pre-cleanup, but if issues persist:

```bash
docker rm -f plexd-e2e-mockapi plexd-e2e-systemd plexd-e2e-ingress-target plexd-e2e-pebble plexd-e2e-relay-peer plexd-e2e-relay-holder plexd-e2e-meshnode plexd-e2e-device plexd-e2e-site plexd-e2e-area plexd-e2e-ntp-a plexd-e2e-ntp-b plexd-e2e-ntp-holder
docker network rm plexd-systemd-e2e
```

## Diagnostics Output

On any failure, the `print_diagnostics` function outputs:

| Command | Purpose |
|---------|---------|
| `docker network inspect plexd-systemd-e2e` | Network state and connected containers |
| `docker logs plexd-e2e-mockapi` | Mock API server logs |
| `docker logs plexd-e2e-pebble` | Pebble's log, its stderr included: the ACME requests plexd sent and the validations of the bridge |
| `docker logs plexd-e2e-ntp-a`, `docker logs plexd-e2e-ntp-b` | The logs of the two NTP servers: `NTP stub started` with the address, or `NTP stub listen failed` |
| `systemctl status plexd` | Service state and recent log lines |
| `journalctl -u plexd -n 100` | Recent plexd service logs |
| `journalctl -u 'plexd-session-helper@*' -n 100` | Recent session helper logs |
| `journalctl -n 50` | Recent system-wide journal entries |
| `ps aux` | Process list inside systemd container |
| `ls -la /etc/plexd/` | Configuration files |
| `ls -la /usr/local/bin/plexd` | Binary presence and permissions |
| `resolvectl status --no-pager` | The container's systemd-resolved: global and per-link DNS servers and domains |
| `wg show` in `plexd-e2e-relay-peer` | The desktop relay peer's `wg0`: its peer, the endpoint and the latest handshake with `plexd0` |

## Key Files

| File | Purpose |
|------|---------|
| `test/e2e/systemd/Dockerfile` | Ubuntu 24.04 systemd container image, with `dbus` and `systemd-resolved` |
| `test/e2e/systemd/test.sh` | Orchestration script (build, install, assert, shutdown, cleanup) |
| `test/e2e/systemd/pebble-config.json` | Pebble's default config with `"tlsPort": 443`; phase 16 mounts it into `plexd-e2e-pebble` as `/test/config/plexd-e2e.json` |
| `test/e2e/systemd/.dockerignore` | Prevents unnecessary files in Docker context |
| `test/e2e/mockapi/Dockerfile` | Mock API image, with `/turnprobe` beside the server |
| `test/e2e/mockapi/mockapi.go` | Mock API server with `/test/assertions` endpoint |
| `test/e2e/mockapi/ntpstub.go` | The mock's [NTP stub](mock-api-server.md#ntp-stub), which phase 27 runs twice as an NTP server |
| `test/e2e/meshpeer/Dockerfile` | Alpine image with `wireguard-tools`, `iproute2`, `netcat-openbsd`, `openssl`, `socat`, `curl`, `nftables` and `chrony`, and `http-target.sh` in `/usr/local/bin/`; phase 16 runs it as the ingress target, phase 17 as the relay peer, as the holder of UDP port 3478 and as the short-lived containers that read the systemd container's network state, phase 18 as the mesh node and as the device, phase 19 as the site, phase 20 as the area node, and phase 27 as the holder of UDP port 123 and as the NTP client that asks `127.0.0.1` |
| `test/e2e/turnprobe/main.go` | The TURN client phase 17 runs in the mock's container as `/turnprobe` (see [turnprobe](mock-api-server.md#turnprobe)) |
| `test/e2e/meshpeer/http-target.sh` | The HTTP target of step 19 of phase 16: socat runs it per connection, and it answers one request with a body that names the server and repeats the request head it read |
| `deploy/systemd/plexd.service` | Production unit file (copied verbatim into container) |
| `deploy/systemd/plexd-session-helper.socket`, `deploy/systemd/plexd-session-helper@.service` | Session helper units (copied verbatim into container) |
| `deploy/systemd/plexd-upgrade-helper.service` | Upgrade helper unit (copied verbatim into container); phase 29 moves it away and back |
| `test/e2e/mockapi/testdata/fixture.bin` | The signed release fixture the mock serves as `v9.9.9`; phase 29 compares the installed binary's SHA-256 with it |
| `Makefile` | `test-e2e-systemd` target |

## See also

- [Docker E2E Test](docker-e2e-test.md) — Docker Compose-based E2E test
- [Kubernetes E2E Test](kubernetes-e2e-test.md) — kind-based Kubernetes E2E test
