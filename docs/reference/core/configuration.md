---
title: Configuration Reference
package: internal/agent
feature: PXD-0001
---

# Configuration Reference

plexd reads its configuration from a YAML file (default on Linux: `/etc/plexd/config.yaml`, overridable with `--config`; see [Platform defaults](#platform-defaults) for macOS and Windows). The file is optional: when no file exists at that path, plexd continues with an empty configuration — defaults apply, and CLI flags and environment variables supply the rest — and logs a single warn-level message naming the path it did not find, so a mistyped `--config` stays visible. A file that exists but cannot be read, a file that is empty, and a file that is not valid YAML, are startup errors that name the path. An empty file is rejected rather than treated as an absent one: a truncated write or a ConfigMap key that rendered to nothing is a broken configuration, not a decision to run without one.

The configuration a command runs on is assembled in four steps:

1. **Unmarshal** the YAML into an `AgentConfig` struct — or start from an empty struct when the file is absent (`ParseConfig()` in `internal/agent/config.go`)
2. **ApplyDefaults** for every zero-valued field
3. **Merge overrides** — CLI flag values, then the `PLEXD_*` environment overrides
4. **Validate** the merged configuration (returns the first error encountered)

Because validation runs on the merged result, a required value may come from any layer: `plexd up --api https://api.example.com` starts with no config file at all, and with a file that omits `api.base_url`.

**Precedence order** (highest to lowest):

1. Agent settings the control plane delivers in the state pull's `agent_settings` block, for the eight keys `log_level`, `heartbeat_interval`, `reconcile_interval`, `proxy`, `uplink_choice`, `discovery_enabled`, `stun_servers` and `ntp_servers`, unless [`agent_settings.pinned`](#agent-settings) names the key or `agent_settings.accept` is `false` (see [Agent Settings](agent-settings.md#precedence))
2. CLI flags (`--api`, `--api-proxy`, `--mode`, `--log-level`)
3. `applyEnvOverrides()` — `PLEXD_*` environment variables (see [Environment Variables](environment-variables.md))
4. Global env vars via `envOrDefault()` (`PLEXD_CONFIG`, `PLEXD_API`, `PLEXD_MODE`), and `PLEXD_LOG_LEVEL`, which `loadMergedConfig()` reads for `plexd up` after `--log-level` and before the file's `log_level`
5. Values in the YAML config file
6. `ApplyDefaults()` for zero-valued fields

The delivered layer applies while `plexd up` runs, from the first state pull on, or from the start when [stored agent settings](agent-settings.md#stored-settings) are restored. It changes none of the local layers 2 to 6, and none of the four steps that assemble the configuration, so the merged configuration, and what `config.dump` prints, stay the local ones.

## Running without a config file

plexd can run entirely from flags and environment variables. For a fresh registration the file-less minimum is `PLEXD_API`, `PLEXD_PROJECT_ID`, `PLEXD_RESOURCE_HANDLE`, and `PLEXD_BOOTSTRAP_TOKEN` — or the equivalent `--api`, `--project-id`, and `--resource-handle` flags plus the token. Every other field falls back to its default.

Fields that have no flag or environment override remain reachable only through the file, which stays the primary configuration surface for host installs.

One default is inverted on this path: `actions.enabled` comes up `false` without a config file, where a file that omits the `actions` block leaves it `true`. `actions.enabled` is the only switch that stops the control plane from executing actions and hooks on the node, so a file that has gone missing — a deleted ConfigMap, a mistyped `--config`, a broken mount — must not silently enable it. A deliberately file-less deployment that wants action execution sets `PLEXD_ACTIONS_ENABLED=true`. The `false` default also refuses local runs through `plexd actions run`, so a file-less node that should run built-ins locally sets `PLEXD_ACTIONS_ENABLED=true` too.

`agent_settings.accept` is not inverted: it is `true` with and without a file, because a delivered setting carries no code and no trust anchor. A file-less host that refuses delivered settings sets `PLEXD_AGENT_SETTINGS_ACCEPT=false` (see [agent_settings](#agent-settings)).

> For the full list of overrides, see [Environment Variables](environment-variables.md).

---

## Platform defaults

plexd resolves its configuration, data and runtime directories from the host it runs on. Every value below is a default: `--config`, `PLEXD_CONFIG`, the YAML keys and the `PLEXD_*` overrides replace it, and they take precedence on every platform.

| Path | Linux | macOS | Windows |
|------|-------|-------|---------|
| Configuration file (`--config`, `PLEXD_CONFIG`) | `/etc/plexd/config.yaml` | `/Library/Application Support/plexd/config.yaml` | `%ProgramData%\plexd\config.yaml` |
| `data_dir` | `/var/lib/plexd` | `/Library/Application Support/plexd/data` | `%ProgramData%\plexd\data` |
| `registration.token_file` | `/etc/plexd/bootstrap-token` | `/Library/Application Support/plexd/bootstrap-token` | `%ProgramData%\plexd\bootstrap-token` |
| `actions.hooks_dir` | `/etc/plexd/hooks` | `/Library/Application Support/plexd/hooks` | `%ProgramData%\plexd\hooks` |
| `node_api.socket_path` | `/var/run/plexd/api.sock` | `/var/run/plexd/api.sock` | `\\.\pipe\plexd` |
| Runtime directory (`plexd install`) | `/var/run/plexd` | `/var/run/plexd` | `%ProgramData%\plexd\run` |
| Binary (`plexd install`) | `/usr/local/bin/plexd` | `/usr/local/bin/plexd` | `%ProgramFiles%\plexd\plexd.exe` |
| Service definition | `/etc/systemd/system/plexd.service` | `/Library/LaunchDaemons/com.plexsphere.plexd.plist` | SCM service `plexd` (no file) |
| Service log | journald | `/Library/Logs/plexd/plexd.log` | Application Event Log, source `plexd` |

`%ProgramData%` is the `ProgramData` environment variable, which Windows sets for every process including services. plexd falls back to `C:\ProgramData` when it is unset or empty. `%ProgramFiles%` is read the same way, with `C:\Program Files` as its fallback.

macOS resolves the system locations only, with no per-user fallback under `~/Library`. The CLI reaches the node API socket without knowing who started the daemon, so a per-user runtime directory would send `plexd status` looking for a socket a root daemon never created. An unprivileged macOS run sets `--config` and `data_dir` itself.

The sections below show the Linux value in their Default column.

---

## Top-Level Fields

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `mode` | string | `node` | Operating mode: `node` or `bridge`. Bridge mode enables bridge-specific subsystems when `bridge.enabled: true`. |
| `log_level` | string | `info` | Log level: `debug`, `info`, `warn`, `error`. `PLEXD_LOG_LEVEL` overrides it, and `--log-level` overrides both; the file's key applies when neither is set. Earlier releases ignored the file's key in `plexd up`, because the flag's default of `info` outranked it, so a host whose file sets `log_level: debug` logs at Debug after the upgrade. A delivered `log_level` replaces the local level while `plexd up` runs (see [Agent Settings](agent-settings.md#how-each-value-applies)). |
| `data_dir` | string | `/var/lib/plexd` (Linux) | Directory for persistent agent data. Propagated to `registration.data_dir` and `node_api.data_dir` at runtime. Per platform; see [Platform defaults](#platform-defaults). |

---

## api

Control plane HTTP client configuration.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `base_url` | string | — (required) | Control plane API base URL, e.g. `https://api.plexsphere.com`. Required in the merged configuration — the value may come from the file, `--api`, or `PLEXD_API`. |
| `tls_insecure_skip_verify` | bool | `false` | Disable TLS certificate verification. **WARNING:** Only for development/testing. For a control plane behind a private CA, set `tls_ca_file` instead. Refused beside `proxy_url`, `uplinks`, `pinned_keys` or an explicit `discovery.enabled: true`, and while it is set plexd uses no uplink Node the state pull lists and discovers none. See [Control plane key pins](#control-plane-key-pins). |
| `tls_ca_file` | string | — | Path to a PEM file whose certificates plexd trusts for the control plane, in addition to the system roots. Only its certificates are used; other blocks are skipped. A relative path resolves against the working directory. `PLEXD_API_TLS_CA_FILE` overrides it. Mutually exclusive with `tls_insecure_skip_verify`. See [CA bundle](#ca-bundle). |
| `pinned_keys` | list | `[]` | At most 8 pins of the control plane's keys: the SHA-256 of a certificate's SubjectPublicKeyInfo in padded standard base64, 44 characters. With any set, plexd accepts the control plane's TLS session only when a certificate of a chain it verified carries a pinned key. It needs an `https` `base_url` and is mutually exclusive with `tls_insecure_skip_verify`. `PLEXD_API_PINNED_KEYS` replaces the list. See [Control plane key pins](#control-plane-key-pins). |
| `proxy_url` | string | — | HTTP proxy that plexd reaches the control plane through, as a CONNECT tunnel, before any uplink Node: an `http` or `https` URL, with the proxy's credentials as its userinfo. It needs an `https` `base_url`. `PLEXD_API_PROXY` overrides it, and `--api-proxy` overrides both. Empty means a direct connection, whatever `HTTPS_PROXY` says. A delivered `proxy` takes the place of the local proxy while `plexd up` runs. See [HTTP proxy](#http-proxy). |
| `proxy_ca_file` | string | — | Path to a PEM file whose certificates plexd trusts for an `https` proxy, in addition to the system roots, and not for the control plane. `PLEXD_API_PROXY_CA_FILE` overrides it. See [HTTP proxy](#http-proxy). |
| `proxy_password_file` | string | — | Path to a file whose content, without trailing line ends, replaces the password in `proxy_url`. The URL must name a user. `PLEXD_API_PROXY_PASSWORD_FILE` overrides it. See [HTTP proxy](#http-proxy). |
| `uplinks` | list | `[]` | At most 16 uplink Nodes plexd may reach the control plane through when the direct connection or the proxy fails, ranked with the ones the state pull lists. Each names a `node_id`, `addresses`, a `port`, a `priority`, the `fingerprint` of the listener's key and an optional `access_key`. It needs an `https` `base_url`. See [Uplink Nodes](#uplink-nodes). |
| `discovery` | object | enabled | The discovery of uplink Nodes with DNS-SD in the site's DNS and with mDNS on the node's links, the service type `_plexd-uplink._tcp`, when every ranked path to the control plane has failed. `discovery.enabled: false` turns it off; unset, it is on. It does nothing with an `http` `base_url` or with `tls_insecure_skip_verify`, and an explicit `enabled: true` is refused in both cases. A delivered `discovery_enabled` overrides `enabled` while `plexd up` runs. See [Uplink discovery](#uplink-discovery). |
| `connect_timeout` | duration | `10s` | Maximum time to wait for a TCP connection: to the control plane, to the proxy when `proxy_url` is set, and to each address of an uplink Node |
| `request_timeout` | duration | `30s` | Maximum time for a complete HTTP request/response cycle. On the SSE event stream it bounds only the setup: the wait for the response headers, and the problem body of a non-2xx answer. It does not cut an open stream. |
| `sse_idle_timeout` | duration | `90s` | Maximum idle time on the SSE stream before reconnecting. It is the only bound on an open stream: any byte resets it, the control plane's keep-alive comments included. Must not be negative. |
| `sse_reprobe_interval` | duration | `10m` | How often pull-only delivery re-probes the SSE endpoint after the control plane descoped it. Must be at least `1s` when set. |

### CA bundle

`api.tls_ca_file` names a PEM file whose certificates plexd trusts when it talks to the control plane. `local_endpoint.tls_ca_file` in `metrics`, `log_fwd` and `audit_fwd` does the same for that section's local endpoint. Nothing outside plexd changes on the host. Three facts hold for each of these keys:

- **The file is added to the system roots; it does not replace them.** A certificate that chains to a CA in the host's trust store still verifies with the key set, so a public CA keeps working, and a control plane that later moves to a public certificate needs no configuration change.
- **plexd reads the file at startup and not again while it runs.** A changed or replaced file takes effect at the next restart. `plexd up` reads a `local_endpoint.tls_ca_file` twice while it starts: once to check it before it registers, and again when it builds that endpoint's reporter.
- **Under the shipped systemd unit, a file under `/home`, `/root` or `/run/user` is unreadable.** `plexd install` writes the unit with `ProtectSystem=full` and `ProtectHome=true`, which make those directories inaccessible to plexd. This is why `plexd install --ca-file` copies the bundle into the config directory: to `/etc/plexd/control-plane-ca.pem` on Linux, `/Library/Application Support/plexd/control-plane-ca.pem` on macOS and `%ProgramData%\plexd\control-plane-ca.pem` on Windows.

```yaml
api:
  base_url: https://api.example.com
  tls_ca_file: /etc/plexd/control-plane-ca.pem
```

plexd uses only the certificates in the file and skips every other PEM block, such as a private key in a combined file. A file without a certificate is refused. A relative path resolves against the working directory of the process, so a service should be given an absolute path.

`tls_ca_file` and `tls_insecure_skip_verify: true` are mutually exclusive in `api` and in each `local_endpoint`. Validation checks a local endpoint only when its section is enabled and its `url` is set, and refuses a configuration that sets both:

| Section | Error |
|---------|-------|
| `api` | `api: config: tls_ca_file and tls_insecure_skip_verify are mutually exclusive` |
| `metrics.local_endpoint` | `metrics: config: local_endpoint: tls_ca_file and tls_insecure_skip_verify are mutually exclusive` |
| `log_fwd.local_endpoint` | `logfwd: config: local_endpoint: tls_ca_file and tls_insecure_skip_verify are mutually exclusive` |
| `audit_fwd.local_endpoint` | `auditfwd: config: local_endpoint: tls_ca_file and tls_insecure_skip_verify are mutually exclusive` |

`plexd up` builds a reporter for every local endpoint that sets a `url`, whether its section is enabled or not, so it also refuses the combination for such an endpoint before it registers, for example with `plexd up: metrics.local_endpoint: tls_ca_file and tls_insecure_skip_verify are mutually exclusive`.

A file that cannot be read, or that holds no certificate, stops plexd at startup with an error that names the file: `api.tls_ca_file` stops `plexd up` and `plexd join`, and a `local_endpoint.tls_ca_file` stops `plexd up`. Both commands build the control plane client before they register, and `plexd up` checks the local endpoints before that, so a bad file never spends a redemption of the bootstrap token:

```text
plexd up: create client: api: config: tls_ca_file: read CA file: open /etc/plexd/control-plane-ca.pem: no such file or directory
plexd join: create client: api: config: tls_ca_file: no certificate found in CA file /etc/plexd/control-plane-ca.pem
plexd up: metrics.local_endpoint: tls_ca_file: read CA file: open /etc/plexd/metrics-ca.pem: no such file or directory
```

`PLEXD_API_TLS_CA_FILE` overrides `api.tls_ca_file` in `plexd up` and in `plexd join` (see [Environment Variables](environment-variables.md#plexd-up-variables)), and the mutual exclusion is checked on the merged value. No flag of `plexd up` or `plexd join` sets either key, and no environment variable sets `local_endpoint.tls_ca_file`.

`plexd install --ca-file <path>` checks the file before it changes anything on the host: a file that cannot be read or holds no certificate fails the install and leaves the host as it was. It copies only the certificates, never a private key, with mode 0644. It writes `api.tls_ca_file` into `config.yaml` only when it generates a new one. An existing `config.yaml` is preserved: the bundle is still copied, the install warns `existing config preserved, api.tls_ca_file not written`, and the key has to be added by hand. `plexd uninstall --purge` removes the copy with the config directory, and a plain `plexd uninstall` keeps it. See [`plexd install`](cli.md#plexd-install).

### Control plane key pins

`api.pinned_keys` pins the keys plexd accepts for the control plane. With any pin set, plexd first verifies the control plane's certificate chain as it does without pins, against the system roots or `tls_ca_file`, and then accepts the TLS session only when the SHA-256 of the SubjectPublicKeyInfo of some certificate in a chain it verified equals a pin. A pin can name the leaf's key, an intermediate's or the root's. A pin of a CA keeps working when the leaf is renewed with a new key; a pin of the leaf does not.

```yaml
api:
  base_url: https://api.example.com
  pinned_keys:
    - "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
```

The example pin is the SHA-256 of empty input and names no key. Compute the pin of a certificate with:

```sh
openssl x509 -pubkey -noout -in ca.pem | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
```

- **A pin is matched only against a verified chain.** A CA certificate is public, so any server can send one beside a chain of its own; plexd never matches a certificate it did not verify. A proxy that inspects TLS presents a chain its own CA issued, whose keys no pin names, so plexd refuses it from the first connection on, registration included.
- **The pins guard every connection to the host and port of `base_url`**: the direct connection, the CONNECT tunnel through an [HTTP proxy](#http-proxy) and the tunnel through an [uplink Node](#uplink-nodes), for every request, the event stream and the WebSocket of each terminal session. A connection to another address, such as the upload URL of a large execution output, is not pinned.
- **A connection whose chain carries no pinned key fails** with `api: no certificate in the control plane's verified chain has a pinned key`. On a path with uplink Nodes the failed route costs one dial, and plexd moves to the next path. See [Control plane key not pinned](../../guide/troubleshooting.md#control-plane-key-not-pinned).
- **plexd logs the pins once, at startup,** as `control plane key pins loaded` at Info with their `count`.

`PLEXD_API_PINNED_KEYS` replaces the list in `plexd up` and `plexd join`: a comma-separated list, each entry trimmed of blanks. An unset, empty or blank variable keeps the file's list. An empty entry is kept, so a trailing comma is refused as an entry that is not a pin. The control plane's join commands write this variable into `/etc/plexd/environment` (see [Bare-metal installation](../../how-to/bare-metal-installation.md#control-plane-key-pins)). No flag sets the pins.

Before the control plane's chain moves to a key no pin names, as when its certificate moves to another CA, add a pin of the new key to every node that has pins, or the node refuses the control plane once the chain moves.

`tls_insecure_skip_verify: true` verifies nothing, so a proxy or an uplink Node on the path could read and change every request. Validation therefore refuses it beside `proxy_url` and beside `uplinks`, and while it is set plexd ranks no uplink Node the state pull lists either: it stays on the direct path and logs `uplink Nodes not used: tls_insecure_skip_verify is set` at Warn with the `count` of entries, once for each new set of uplink Nodes. After the exclusion in [CA bundle](#ca-bundle), validation checks these rules and returns the first error in this order; `<i>` and `<j>` are positions in the list:

| Condition | Error |
|-----------|-------|
| `tls_insecure_skip_verify` with `proxy_url` | `api: config: tls_insecure_skip_verify cannot be used with proxy_url` |
| `tls_insecure_skip_verify` with any `uplinks` entry | `api: config: tls_insecure_skip_verify cannot be used with uplinks` |
| More than 8 pins | `api: config: pinned_keys holds <n> entries, at most 8` |
| A pin that is not 44 characters that decode to 32 bytes | `api: config: pinned_keys[<i>]: not 44 characters of padded standard base64 of 32 bytes` |
| A pin that repeats an earlier one | `api: config: pinned_keys[<i>]: already pinned_keys[<j>]` |
| Pins with a `base_url` that is not `https` | `api: config: pinned_keys need an https base_url` |
| Pins with `tls_insecure_skip_verify` | `api: config: pinned_keys and tls_insecure_skip_verify are mutually exclusive` |

`plexd up` and `plexd join` stop at these errors before they register, so none of them spends a redemption of the bootstrap token.

Source: `internal/api/config.go`, `internal/api/client.go`, `internal/api/paths.go`

### HTTP proxy

`api.proxy_url` names an HTTP proxy. plexd then opens the connections of its control-plane client as CONNECT tunnels through that proxy while it is the path in use: registration, the heartbeat, the state pull, every report, the event stream, the WebSocket of each terminal session, and the upload of a large execution output, whose URL can name another host. When the proxy fails and uplink Nodes are configured or pulled, plexd moves to them (see [Uplink Nodes](#uplink-nodes)). The control plane's TLS session runs inside the tunnel and is verified as on a direct connection, so the proxy forwards ciphertext. [Reaching the Control Plane through an HTTP Proxy](../../how-to/http-proxy.md) shows the setup step by step.

```yaml
api:
  base_url: https://api.example.com
  proxy_url: https://node@proxy.example.com:3129
  proxy_password_file: /etc/plexd/proxy-password
  proxy_ca_file: /etc/plexd/proxy-ca.pem
```

- **Only this setting selects a proxy.** plexd does not read `HTTPS_PROXY` and `NO_PROXY` for the control plane, so an upgrade changes the path of no node. When `HTTPS_PROXY` or `https_proxy` is set and no proxy is configured, `plexd up` and `plexd join` log one Info line that starts with `HTTPS_PROXY is set but the control plane client does not read it`. Its key `variable` holds the name of the variable, and the line never holds its value. With a proxy set, plexd never falls back to a direct connection, and while the proxy is the path in use no destination bypasses it.
- **The proxy is an `http` or `https` URL.** Without a port, `http` uses 80 and `https` uses 443. With `http`, plexd sends the CONNECT and the proxy's credentials unencrypted. SOCKS is not supported.
- **The credentials are sent as Basic authentication.** They are the URL's userinfo, where reserved characters have to be percent-encoded. A user name without a password is sent with an empty one. The content of `proxy_password_file` replaces the URL's password and is used as it is, without trailing line ends and without percent-decoding. No other scheme, such as Digest, NTLM or Negotiate, is supported.
- **The proxy and the control plane are trusted separately.** The certificate of an `https` proxy is always verified, against the system roots plus `proxy_ca_file`. `tls_ca_file` and `pinned_keys` govern the control plane's certificate only, and a certificate in `proxy_ca_file` never vouches for the control plane. When one private CA signed both certificates, both keys can name the same file. `tls_insecure_skip_verify` cannot be used with a proxy (see [Control plane key pins](#control-plane-key-pins)).
- **plexd reads both files at startup and not again while it runs.** A changed file takes effect at the next restart. Under the shipped systemd unit, the places that are unreadable for a [CA bundle](#ca-bundle) are unreadable for these files too. A proxy the control plane delivers needs no restart and no file: its CA bundle comes in the state pull and its password in a sealed fetch.
- **A failing proxy is a transient error.** plexd retries a proxy that cannot be reached, and one that refuses the CONNECT with any status, under the same backoff as any network error. Registration stops retrying after `registration.max_retry_duration`. A refused CONNECT reads `api: proxy <proxy> refused CONNECT to <host:port>: <status>`, for example with `407 Proxy Authentication Required`. An unreachable proxy and a TLS handshake that the proxy fails read `proxyconnect tcp: …`. A proxy that accepts the connection and does not answer usually ends in a request timeout, which does not name the proxy. See [Agent fails to register](../../guide/troubleshooting.md#agent-fails-to-register).

`connect_timeout` bounds the TCP connection to the proxy, and `request_timeout` every step after it: the TLS handshake with an `https` proxy, the CONNECT, and the control plane's TLS handshake. A request, and the setup of the event stream, waits no longer than `request_timeout` in all, the tunnel included.

Validation checks the merged configuration, opens no file, and returns the first error in this order. No error repeats `proxy_url`, which can hold a password; the scheme is the only part an error names:

| Condition | Error |
|-----------|-------|
| `proxy_ca_file` without `proxy_url` | `api: config: proxy_ca_file needs proxy_url` |
| `proxy_password_file` without `proxy_url` | `api: config: proxy_password_file needs proxy_url` |
| `proxy_url` does not parse | `api: config: proxy_url is not a valid URL` |
| A scheme other than `http` and `https` | `api: config: proxy_url: scheme "<scheme>" is not supported, want http or https` |
| No host | `api: config: proxy_url has no host` |
| A path other than `/`, a query or a fragment | `api: config: proxy_url must not carry a path, query or fragment` |
| `base_url` is not `https` | `api: config: proxy_url needs an https base_url` |
| `proxy_ca_file` with an `http` proxy | `api: config: proxy_ca_file needs an https proxy_url` |
| `proxy_password_file` without a user name in `proxy_url` | `api: config: proxy_password_file needs a user name in proxy_url` |

A proxy needs an `https` `base_url` because a proxy in front of a plain-HTTP control plane would get every request itself instead of a CONNECT, the node's bearer token included.

A file that cannot be used stops `plexd up` and `plexd join` at startup, before they register, so it never spends a redemption of the bootstrap token:

```text
plexd up: create client: api: config: proxy_password_file: read password file: open /etc/plexd/proxy-password: no such file or directory
plexd join: create client: api: config: proxy_password_file: /etc/plexd/proxy-password is empty
plexd join: create client: api: config: proxy_ca_file: no certificate found in CA file /etc/plexd/proxy-ca.pem
```

At startup plexd logs `control plane reached through an HTTP proxy` at Info, with the URL as `proxy` and, when it is set, `proxy_ca_file`. The URL's password reads `xxxxx`, also when it comes from the password file. The line says which proxy plexd uses, not that the proxy answers. `plexd up` logs it again whenever route 0 changes its proxy while it runs, and logs `control plane reached directly` when route 0 returns to a direct connection.

The `config.dump` action prints `proxy_url` with its password as `xxxxx`. Its rule for sensitive keys looks at the whole line, so it prints `proxy_url` as `[REDACTED]` when the URL contains `secret`, `token`, `key` or `password`, for example in a host name, and it prints every non-empty `proxy_password_file` that way.

`--api-proxy` overrides `PLEXD_API_PROXY`, which overrides `api.proxy_url`. `PLEXD_API_PROXY_CA_FILE` and `PLEXD_API_PROXY_PASSWORD_FILE` override their keys, which have no flag. An empty flag or variable overrides nothing. All of them apply to `plexd up` and `plexd join`.

In `plexd up`, a `proxy` the control plane delivers in the `agent_settings` block overrides all of them, unless [`agent_settings`](#agent-settings) pins `proxy` or refuses delivered settings. plexd puts it in force without a restart and runs it on trial: when no state pull succeeds through the new path within `agent_settings.trial_timeout`, it returns to the proxy, or the direct connection, that worked before. A block that stops delivering a proxy returns route 0 to these keys, also on trial. See [Agent Settings](agent-settings.md#trial-and-rollback). `plexd join` takes no delivered setting. `plexd install` has no option for the proxy, and it writes `config.yaml` with mode 0644, which every local user can read. Keep the password out of that file.

A plexd release from before these keys ignores them and connects directly. After a rollback, a node whose only way out is the proxy no longer reaches the control plane.

Source: `internal/api/config.go`, `internal/api/proxy.go`, `internal/api/rootcas.go`

### Uplink Nodes

`api.uplinks` lists uplink Nodes plexd may reach the control plane through: nodes of the same Area that serve the [uplink role](../networking/uplink-node.md), a TLS CONNECT listener in front of the control plane. plexd ranks them after the direct connection, or the proxy when `proxy_url` is set, together with the uplink Nodes the state pull lists, moves to the first that works when its path fails, and returns to a better path within about a minute after it comes back. The local entries matter when the pull's list is not known yet: at the first registration of a node at a site without egress, or with a stored list that no longer works. A delivered `uplink_choice` narrows and orders the pull's uplink Nodes in `plexd up` and leaves these entries ranked after the chosen ones (see [Agent Settings](agent-settings.md#how-each-value-applies)). [Reaching the Control Plane Through Uplink Nodes](../networking/uplink-node.md#reaching-the-control-plane-through-uplink-nodes) describes the ranking and the failover.

```yaml
api:
  base_url: https://api.example.com
  uplinks:
    - node_id: 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1
      addresses: [192.0.2.10, uplink-a.site.example]
      port: 8443
      priority: 100
      fingerprint: "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio="
      access_key:
        name: site-a
        secret_file: /etc/plexd/uplink-site-a.key
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `node_id` | string | — (required) | The uplink Node's id, a UUID in either letter case; plexd lowercases it. Used once in the list. An entry for the node's own id is never dialed. |
| `addresses` | list | — (required) | 1 to 8 addresses of the uplink Node, dialed in order: IP literals without a zone, or host names of letters, digits, `-` and `.`. |
| `port` | int | — (required) | The listener's TCP port, 1 to 65535. |
| `priority` | int | `100` | 0 to 65535. A lower priority ranks first; at an equal priority the pull's entries rank before the local ones, then the lower `node_id`. |
| `fingerprint` | string | — (required) | The SHA-256 of the listener key's SubjectPublicKeyInfo in padded standard base64, 44 characters, as the uplink Node reports it and the pull carries it. plexd sends nothing to a listener whose key does not match. |
| `access_key` | object | — | The key the listener asks for: a `name` (the user-id plexd sends, not empty, no `:`) and a `secret_file` that holds the secret, 32 to 256 bytes of 0x21 to 0x7E; trailing line ends are stripped. No secret is written inline. Omit it for a listener that asks for no key. |

Validation checks the merged configuration, opens no file, and returns the first error in this order; `<i>` and `<j>` are the positions in the list:

| Condition | Error |
|-----------|-------|
| More than 16 entries | `api: config: uplinks holds <n> entries, at most 16` |
| `base_url` is not `https` | `api: config: uplinks need an https base_url` |
| `node_id` is not a UUID | `api: config: uplinks[<i>]: node_id "<id>" is not a UUID` |
| `node_id` repeats an earlier one, in either letter case | `api: config: uplinks[<i>]: node_id "<id>" is already the node_id of uplinks[<j>]` |
| No address, or more than 8 | `api: config: uplinks[<i>]: addresses holds <n> entries, want 1 to 8` |
| An address that is neither an IP literal nor a host name | `api: config: uplinks[<i>]: addresses[<j>]: "<address>" is not an IP literal or a host name` |
| `port` outside 1 to 65535 | `api: config: uplinks[<i>]: port <port> is not 1 to 65535` |
| `priority` outside 0 to 65535 | `api: config: uplinks[<i>]: priority <priority> is not 0 to 65535` |
| `fingerprint` is not 44 characters that decode to 32 bytes | `api: config: uplinks[<i>]: fingerprint: not 44 characters of padded standard base64 of 32 bytes` |
| `access_key` without a `name` | `api: config: uplinks[<i>]: access_key: name is required` |
| `access_key.name` holds a `:` | `api: config: uplinks[<i>]: access_key: name "<name>" holds a ':'` |
| `access_key` without a `secret_file` | `api: config: uplinks[<i>]: access_key: secret_file is required` |

Uplink Nodes need an `https` `base_url` for the reason a proxy does: the uplink Node would otherwise read every request, the node's bearer token included. For the same reason `uplinks` cannot be used with `tls_insecure_skip_verify`, and while that option is set plexd ranks no uplink Node the state pull lists and logs `uplink Nodes not used: tls_insecure_skip_verify is set` (see [Control plane key pins](#control-plane-key-pins)). `pinned_keys` holds inside the tunnel as on a direct connection. The error reads `plexd join: api: config: uplinks need an https base_url` at `plexd join`, which validates before it builds its client.

`plexd up` and `plexd join` read each secret file once, when they build the client, and stop before they register when one cannot be used. The error names the file and never its content:

```text
plexd up: create client: api: config: uplinks[0]: access_key: secret_file: open /etc/plexd/uplink-site-a.key: no such file or directory
plexd join: create client: api: config: uplinks[0]: access_key: secret_file: /etc/plexd/uplink-site-a.key holds no secret of 32 to 256 bytes of 0x21 to 0x7E
```

The key has no flag and no environment variable. A plexd release from before it ignores the key and never dials an uplink Node.

Source: `internal/api/config.go`, `internal/api/paths.go`, `internal/api/uplinkdial.go`

### Uplink discovery

When every ranked path to the control plane has failed, plexd looks for uplink Nodes that no entry names: with DNS-SD (RFC 6763) under the host's search domains in the site's DNS, and with mDNS (RFC 6762) on the node's links. Both use the service type `_plexd-uplink._tcp`. A discovered uplink Node ranks after the direct connection or the proxy, after every `api.uplinks` entry and after every uplink Node the state pull lists, whatever its SRV priority. Discovery runs inside the request whose paths all failed, `plexd join`'s registration included, at most once a minute and for at most 5 seconds. [Discovering Uplink Nodes](../networking/uplink-node.md#discovering-uplink-nodes) describes the records, how a site's DNS team publishes them, both browses, the order and the access keys.

```yaml
api:
  base_url: https://api.example.com
  discovery:
    enabled: false
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Discover uplink Nodes when every ranked path has failed. `false` turns discovery off; unset counts as `true`. A delivered `discovery_enabled` overrides it while `plexd up` runs. |

Discovery runs only while `enabled` is not `false`, `base_url` is `https` and `tls_insecure_skip_verify` is not set. Without verification a discovered uplink Node would hold the control plane's TLS session, and an `http` control plane would be spoken to in the clear through it. Left unset, `enabled` stays inert in those two cases. An explicit `enabled: true` is refused there, so the configuration does not promise what plexd will not do. Validation checks it after `uplinks`:

| Condition | Error |
|-----------|-------|
| `enabled: true` beside `tls_insecure_skip_verify: true` | `api: config: tls_insecure_skip_verify cannot be used with discovery` |
| `enabled: true` with a `base_url` that is not `https` | `api: config: discovery needs an https base_url` |

A discovered uplink Node carries no trust. plexd dials it as any uplink Node: it checks the listener's key against the record's fingerprint before it sends anything, and verifies the control plane's TLS session inside the tunnel, `pinned_keys` included. It sends an access key only to a listener whose fingerprint is that of an `api.uplinks` entry or of an entry the pull lists, and only that entry's key. Discovered uplink Nodes are not stored, so a restart discovers again.

Discovery reads `/etc/resolv.conf`, or on Windows the adapters' DNS servers and the registry's search list, and asks the host's resolvers. On the links it needs UDP 5353 inbound and outbound, which plexd's [host firewall guard](../networking/host-firewall.md) does not open. A node that serves the uplink role answers the mDNS queries for its listener unless [`uplink.announce`](#uplink) is `false`.

The key has no flag and no environment variable. In `plexd up`, a `discovery_enabled` the control plane delivers takes its place, unless [`agent_settings`](#agent-settings) pins the key or refuses delivered settings. A delivered `true` is `invalid` in the two cases above, and a change of the switch runs on trial (see [Agent Settings](agent-settings.md#trial-and-rollback)). A plexd release from before it ignores the key and never discovers.

Source: `internal/api/config.go`, `internal/api/paths.go`, `internal/dnssd/`

---

## registration

Node registration and bootstrap authentication.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `project_id` | string | — | Platform project UUID to register into. Required for fresh registration (validated at registration time, not config parse). |
| `resource_handle` | string | — | Platform Resource handle to bind to. Required for fresh registration. |
| `requested_resource_id` | string | — | Optional resource ID override used when substrate naming differs from the platform handle. |
| `token_file` | string | `/etc/plexd/bootstrap-token` (Linux) | Path to the bootstrap token file. Per platform; see [Platform defaults](#platform-defaults). |
| `token_env` | string | `PLEXD_BOOTSTRAP_TOKEN` | Environment variable name for the bootstrap token |
| `token_value` | string | — | Direct token value override |
| `use_metadata` | bool | `false` | Enable the cloud metadata service (IMDS) as a fallback source for registration inputs |
| `metadata_token_path` | string | `/plexd/bootstrap-token` | Metadata key path for the bootstrap token (e.g. IMDS) |
| `metadata_timeout` | duration | `2s` | Maximum time to wait for a metadata service response |
| `max_retry_duration` | duration | `5m` | Maximum duration to retry registration. A wait on a `429 token_rate_limited` answer does not count, and the budget starts again after it (see [Rate-limited bootstrap token](registration.md#rate-limited-bootstrap-token)) |

> `data_dir` is propagated from the top-level `data_dir` at runtime. It does not appear in the YAML.

Source: `internal/registration/config.go`

---

## heartbeat

Periodic heartbeat reporting to the control plane.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `interval` | duration | `30s` | Heartbeat send interval. It also paces the [handshake report](heartbeat-service.md#handshake-reporter) (`POST /v1/nodes/{node_id}/handshakes`) and, on a bridge, the [relay status report](../bridge/nat-relay.md#relay-status-report) (`PUT /v1/nodes/{node_id}/relay-status`), which the control plane counts as absent when it is not repeated within three of the Domain's heartbeat intervals. It is also the tick of the [policy status report](../networking/network-policy.md#policy-status-report) (`PUT /v1/nodes/{node_id}/policy-status`), which sends on a tick only when the drop counters moved or the last send failed. On a bridge it is also the interval of the [ingress status report](../bridge/public-ingress.md#ingress-status-report) (`PUT /v1/nodes/{node_id}/ingress-status`), which plexd sends once at start, on every tick, and when a rule's entry changes, at most once per 5 s. On Linux it is also the interval at which the [host firewall guard](../networking/host-firewall.md#triggers) checks the host firewall. On a node the pull assigns the uplink role, it is also the interval of the [uplink status report](../networking/uplink-node.md#the-status-report) (`PUT /v1/nodes/{node_id}/uplink-status`), which plexd sends on every tick and when the state changes. On a node the pull marks as a time server, it is also the interval of the [time server status report](../networking/time-server.md#the-status-report) (`PUT /v1/nodes/{node_id}/time-server-status`), which plexd sends on every tick and when the state changes. On a bridge it is also the interval of the [user access](../bridge/user-access-integration.md), [site-to-site](../bridge/site-to-site-vpn.md) and [desktop relay](../bridge/desktop-relay.md#desktop-relay-status-report) status reports. It is also the interval at which the status report publisher sends the `status.*` state reports when their payload changed, and at which the [round-trip probe](../networking/wireguard.md#round-trip-probe) probes each peer. Keep it at or below the Domain's reachability heartbeat interval: the control plane floors its edge thresholds at 180s plus the Domain's interval, so a longer local interval makes mesh edges read `stale` between reports. A delivered `heartbeat_interval` replaces it while `plexd up` runs and re-paces the heartbeat and all twelve loops without a restart (see [Agent Settings](agent-settings.md#how-each-value-applies)). |

> `node_id` is set at runtime from the registration identity. It does not appear in the YAML.

Source: `internal/agent/heartbeat.go`

---

## reconcile

State reconciliation loop.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `interval` | duration | `60s` | Time between reconciliation cycles. Minimum: `1s`. Three intervals are also the floor of the maximum age the control plane can set for the desired state with the state pull's `state_freshness` block: a smaller limit is raised to three intervals, 180 s at the default, so a healthy node never withdraws its state between two pulls. See [State freshness](reconciliation.md#state-freshness). A delivered `reconcile_interval` of 10 to 1200 seconds replaces it while `plexd up` runs: the cycle after the one that applied it comes one new interval later, and the floor becomes three of the new intervals (see [Agent Settings](agent-settings.md#how-each-value-applies)). |

Source: `internal/reconcile/config.go`

---

## node_api

Local node API server (Unix socket and optional HTTP).

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `socket_path` | string | `/var/run/plexd/api.sock` (Linux, macOS) | Unix socket path; on Windows the named pipe name. Per platform; see [Platform defaults](#platform-defaults). |
| `http_enabled` | bool | `false` | Enable the optional HTTP listener |
| `http_listen` | string | `127.0.0.1:9100` | HTTP listen address |
| `http_token_file` | string | — | Path to the HTTP bearer token file |
| `debounce_period` | duration | `5s` | Debounce period for coalescing events |
| `shutdown_timeout` | duration | `5s` | Maximum time to wait for graceful shutdown |

> `data_dir` is propagated from the top-level `data_dir` by `ApplyDefaults()`; `secret_auth_enabled` is set at runtime by `plexd up`. Neither appears in the YAML.

Source: `internal/nodeapi/config.go`

---

## health

Dedicated listener for the unauthenticated Kubernetes probe endpoints `/healthz` and `/readyz`. It is independent of `node_api`, so a probe never needs a credential.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Run the health listener. `plexd up` starts it before registration begins, so a probe during a slow first registration gets an answer instead of a refused connection. On by default because the shipped DaemonSet probes both endpoints unconditionally: an omitted `health` block would leave the probe target unbound, and the resulting liveness failures restart the container in a loop that tears down the WireGuard interface and the firewall chain every time. Set it to `false` only when nothing probes the node. Also settable as [`PLEXD_HEALTH_ENABLED`](environment-variables.md#plexd-up-variables). |
| `listen` | string | `"127.0.0.1:9101"` | Listen address. The default binds loopback deliberately: the endpoints are unauthenticated, and under `hostNetwork: true` a wildcard bind answers on every node NIC and — once the mesh is up — to every WireGuard peer. The kubelet probes from the host network namespace, which is the namespace plexd listens in, so a probe with `host: 127.0.0.1` reaches a loopback-bound listener. Widening this to `":9101"` is an explicit opt-in; adjust the probes' `host` to match. Also settable as [`PLEXD_HEALTH_LISTEN`](environment-variables.md#plexd-up-variables), which is what a Pod-network deployment running without a config file uses — there the kubelet dials the Pod IP and a loopback-bound listener answers nothing. |

`/healthz` answers `200` for as long as the process serves requests — it reports liveness, not control-plane reachability. `/readyz` answers `200` once all readiness conditions hold; otherwise it answers `503` naming the first unmet one, in the order the agent establishes them:

| Condition | `503` body when unmet |
|-----------|-----------------------|
| Registration is not waiting out the rate limit of its bootstrap token | `not ready: registration rate limited` |
| The node holds a registered identity | `not ready: registration pending` |
| The WireGuard interface is up and the deny-by-default firewall baseline is installed | `not ready: data plane not configured` |
| The WireGuard interface is still present and up | `not ready: data plane lost` |
| The control plane accepts the node's credential | `not ready: node credential refused` |
| Event delivery to the control plane is working | `not ready: event delivery stopped` or `not ready: event delivery degraded` |
| Every long-running subsystem is still running | `not ready: subsystem stopped` |

`not ready: registration rate limited` means the control plane answered the last registration attempt with `429 token_rate_limited`: the bootstrap token is valid, but the rate limit of its BootstrapToken policy admits no further redemption yet, and plexd waits for the time the answer named (see [Rate-limited bootstrap token](registration.md#rate-limited-bootstrap-token)). While the next attempt is in flight the body reads `not ready: registration pending` again.

WireGuard setup failure is non-fatal — the agent logs a warning and keeps running — so the data-plane condition is what keeps such a node out of rotation instead of letting it report ready without a tunnel. On Kubernetes this also stops a DaemonSet rolling update from marching across the fleet when a kernel or capability regression breaks WireGuard everywhere.

The data plane is re-checked rather than latched at startup, so an interface deleted or brought down hours later takes the node out of rotation — and puts it back once the interface returns, without a restart. A background poller runs the check every 5 seconds and probes read its last verdict; the endpoints are unauthenticated, so running the check per request would let any caller that reaches the port drive one interface-table dump per `GET`. The check covers the interface only: a firewall baseline flushed by another actor on the node stays undetected.

`not ready: subsystem stopped` means a goroutine that should run for the life of the process exited before shutdown — the reconciler or the node API server. Nothing restarts them and `/healthz` stays `200` by design, so readiness is the only signal; the log line names which subsystem, the response body never does.

For the delivery condition, `streaming` and `pull_only` both count as a working path and `degraded_polling` does not. `not ready: event delivery stopped` is separate: it means the SSE goroutine exited for good — a permanent failure (`403` or `404`) — which the delivery mode alone cannot express, because the reconnect engine returns without ever transitioning it.

`not ready: node credential refused` means the heartbeat parked after three refused heartbeats: the Node was removed from the control plane or its credential revoked (see [Credential Park](heartbeat-service.md#credential-park)). It is checked before event delivery because the SSE stream fails on the same refusal and reports `not ready: event delivery degraded` once the polling-fallback window passes, which would otherwise hide the cause. It clears when a heartbeat probe is accepted again. The stream reconnects at its next attempt once the credential is accepted, so delivery recovers without a restart.

Two consequences are worth knowing before you alert on readiness: the mode only turns to `degraded_polling` after the SSE polling-fallback window (default `5m`), so a node whose stream just broke still reports ready until the window elapses; and a node reports `200` in the short window between its data plane coming up and its first SSE connect. A restart that loads a persisted identity is ready without a fresh registration round-trip.

> For the delivery modes themselves, see [Reading a Node's Event Delivery Mode](../../how-to/delivery-modes.md).

Source: `internal/health/config.go`

---

## actions

Remote action execution and hook management.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Enable action execution: control-plane dispatches and local runs through `plexd actions run`. An omitted key leaves it `true`. An explicit `false` rejects every dispatch with `actions_disabled` and refuses every local run, and it survives defaulting. Without a config file it defaults to `false`; see [Running without a config file](#running-without-a-config-file). |
| `rollouts_enabled` | bool | `true` | Install the hooks the control plane rolls out. An omitted key leaves it `true`, also without a config file; an explicit `false` survives defaulting and is the node owner's veto on delivered scripts: plexd removes every rolled-out hook at start, fetches none, and reports each version the pull lists as `install_failed`. Builtins and the hooks in `hooks_dir` keep working. `plexd up` reports the effective value as `rollouts_enabled` in its startup log line. See [Rolled-out Hooks](../actions/remote-actions-hooks.md#rolled-out-hooks). |
| `hooks_dir` | string | `/etc/plexd/hooks` (Linux) | Directory containing hook scripts. Per platform; see [Platform defaults](#platform-defaults). A name it holds blocks a rollout of that name. |
| `max_concurrent` | int | `5` | Maximum number of concurrent actions. Minimum: `1`. |
| `max_action_timeout` | duration | `10m` | Hard ceiling on a single run. A run ends at the smallest of what is left of the dispatch's `expires_at`, the hook's declared `timeout`, and this value, so neither can lift it, and a run it cuts short fails with `action timed out: max_action_timeout <d>`. Minimum: `10s`. |
| `max_output_bytes` | int64 | `1048576` (1 MiB) | Maximum output size per action in bytes. Minimum: `1024`. |

::: warning Upgrading from a release that used the zero-value heuristic
Earlier releases derived `enabled` from the other fields: `ApplyDefaults()` set it to `true` only when `max_concurrent`, `max_action_timeout`, and `max_output_bytes` were all zero. A config file that set any one of them without an `enabled` key therefore ran with action execution **off**.

That heuristic is gone. `enabled` now means what it says, so a file of that shape comes up with action execution **on** after the upgrade, with no config change. If those nodes are meant to stay off, add an explicit `actions.enabled: false` before rolling the binary forward. `plexd up` reports the effective value as `actions_enabled` in its startup log line, and `config.dump` reports it under `actions.enabled`.
:::

Rolled-out hooks live in `<data_dir>/hooks`, `/var/lib/plexd/hooks` on Linux, and plexd records what it installed in `<data_dir>/hook_rollouts.json`. Neither path is a YAML key: plexd owns that directory and removes every file in it that it did not write, so `hooks_dir` must not point there. plexd counts the two as the same directory when their paths match once both are made absolute, so a relative `hooks_dir` counts, or when both exist and are one directory, reached through a symlink for instance. `plexd up` then logs `rolled-out hooks disabled` at error and runs without rolled-out hooks.

Source: `internal/actions/config.go`

---

## upgrade

Release download and Sigstore bundle verification for the `service.upgrade` action.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `release_base_url` | string | `https://github.com/plexsphere/plexd/releases/download` | Base URL of the release download channel. Assets are fetched from `{release_base_url}/{tag}/{asset}`. Air-gapped setups point this at a mirror. A version the state pull's `plexd_release` pins comes from the control plane's mirror instead, over the node's path to the control plane (see [From the control plane's mirror](../actions/remote-actions-hooks.md#upgrade-from-the-mirror)). |
| `signing_identity_regexp` | string | `^https://github\.com/plexsphere/plexd/\.github/workflows/release\.yml@refs/tags/v.+$` | Regexp the signing certificate's SAN must match. Compiled at validation; a malformed pattern fails with `upgrade: config: compile signing_identity_regexp: ...`. |
| `signing_issuer` | string | `https://token.actions.githubusercontent.com` | Exact OIDC issuer the signing certificate must carry. |
| `trusted_root_path` | string | — (empty) | Path to a Sigstore trusted root JSON file. Empty uses the embedded Sigstore public-good trusted root. |

Under systemd, the [upgrade helper](../deployment/bare-metal-packaging.md#upgrade-helper-unit) that installs a staged release reads `signing_identity_regexp`, `signing_issuer` and `trusted_root_path` from the same file and verifies the release again. plexd's unit keeps `/etc/plexd` read-only for plexd, so a compromised plexd cannot change what the helper accepts. A `trusted_root_path` inside a directory plexd can write, such as `/var/lib/plexd`, would give it the choice of trusted root: keep the file where plexd cannot write it.

Source: `internal/upgrade/config.go`

---

## integrity

Binary and hook integrity verification.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Enable integrity verification: one pass over the binary, `hooks_dir` and the SSH host key at start and one every `verify_interval`, each change reported once to the control plane and then adopted as the baseline. An omitted key leaves it `true`; an explicit `false` turns these baseline checks off and survives defaulting. It does not turn off the executor's check of a hook against its pin before every run, which still refuses a changed hook and reports it as `pre_dispatch`. See [Integrity Verification](../actions/integrity-verification.md#startup-sequence). |
| `binary_path` | string | the running executable | Path to the plexd binary to verify. Empty means the executable `plexd up` runs from, with symlinks resolved; a configured path is used as written. The path keys the baseline, so with the default a binary that moves to a new resolved path, a new Nix store path for instance, starts a new baseline instead of filing a violation. |
| `hooks_dir` | string | — | Directory of hook scripts to sweep against their baselines on every pass. Opt-in: empty sweeps and watches nothing, and nothing copies `actions.hooks_dir` into it; `PLEXD_HOOKS_DIR` sets both. An in-place edit of a hook here files one `hook_checksum` violation and is then adopted; where the directory is also `actions.hooks_dir`, the executor still refuses the edited hook until the agent restarts. |
| `verify_interval` | duration | `5m` | Interval between integrity verification runs. Minimum: `30s`. |
| `watch_enabled` | bool | `true` | Enable inotify file watching. When enabled, file changes in `hooks_dir` trigger immediate checksum recomputation. Has no effect without `hooks_dir`. An omitted key leaves it `true`; an explicit `false` survives defaulting. |

::: warning Upgrading from a release that used the zero-value heuristic
Earlier releases derived `enabled` and `watch_enabled` from `verify_interval`: `ApplyDefaults()` set both to `true` only when `verify_interval` was zero, and left them as written otherwise. Each of the two switches therefore changes meaning after the upgrade, with no config change, in two shapes of config file:

- Without `verify_interval`, an explicit `false` was turned back **on** and is now **off**: `enabled: false` now turns the checks off, and `watch_enabled: false` now turns the watch off.
- With `verify_interval`, an omitted key was **off** and is now **on**: a file without an `enabled` key now runs the checks, and a file without a `watch_enabled` key now watches `hooks_dir` whenever the checks run, also where it sets `enabled: true`.

If nodes of the second shape are meant to stay as they were, add an explicit `integrity.enabled: false`, or `integrity.watch_enabled: false` for the watch alone, before rolling the binary forward. `config.dump` reports the effective values under `integrity.enabled` and `integrity.watch_enabled`. Earlier releases never ran the checks at all, so the first pass after the upgrade stores the baselines and reports nothing.
:::

Source: `internal/integrity/config.go`

---

## metrics

System metrics collection and reporting.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Enable metrics collection. Defaults to `true` via zero-value heuristic. |
| `collect_interval` | duration | `15s` | Interval between collection cycles. Minimum: `5s`. |
| `report_interval` | duration | `60s` | Interval between reporting to the control plane. Minimum: `10s`. Must be >= `collect_interval`. |
| `batch_size` | int | `100` | Maximum number of metric points per report batch. Minimum: `1`. |
| `local_endpoint.url` | string | — | HTTPS URL for a local metrics endpoint. Must use `https://` scheme. Empty means not configured. |
| `local_endpoint.secret_key` | string | — | Authentication credential for the local endpoint. Required when `url` is set. Redacted in config dumps. |
| `local_endpoint.tls_insecure_skip_verify` | bool | `false` | Disable TLS certificate verification for the local endpoint. For an endpoint behind a private CA, set `local_endpoint.tls_ca_file` instead. |
| `local_endpoint.tls_ca_file` | string | — | Path to a PEM file whose certificates plexd trusts for the local endpoint, in addition to the system roots. Mutually exclusive with `local_endpoint.tls_insecure_skip_verify`. Ignored while `url` is empty. No environment variable sets it. See [CA bundle](#ca-bundle). |

> For a step-by-step guide to configuring local endpoints, see [Setting Up Local Endpoint Delivery](../../how-to/local-endpoint-setup.md).

Source: `internal/metrics/config.go`

---

## log_fwd

Log collection and forwarding.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Enable log forwarding. Defaults to `true` via zero-value heuristic. |
| `collect_interval` | duration | `10s` | Interval between collection cycles. Minimum: `5s`. |
| `report_interval` | duration | `30s` | Interval between reporting to the control plane. Must be >= `collect_interval`. |
| `batch_size` | int | `200` | Maximum number of log entries per report batch. Minimum: `1`. |
| `file_patterns` | []string | — | Glob patterns for file-based log collection, e.g. `["/var/log/app/*.log"]`. The daemon's own log is collected by the platform log source, so listing it here forwards every one of its lines twice. |
| `filter.min_severity` | string | — | Drop log entries below this severity level (syslog severities: `emerg`, `alert`, `crit`, `err`, `warning`, `notice`, `info`, `debug`) |
| `filter.include_units` | []string | — | Only pass entries matching one of these unit names. The unit name is the systemd unit on Linux (`plexd.service` for the daemon) and `plexd` on macOS and Windows. |
| `filter.exclude_units` | []string | — | Drop entries matching any of these unit names. Takes precedence over `include_units`. The unit name is the systemd unit on Linux (`plexd.service` for the daemon) and `plexd` on macOS and Windows. |
| `local_endpoint.url` | string | — | HTTPS URL for a local log forwarding endpoint. Must use `https://` scheme. Empty means not configured. |
| `local_endpoint.secret_key` | string | — | Authentication credential for the local endpoint. Required when `url` is set. Redacted in config dumps. |
| `local_endpoint.tls_insecure_skip_verify` | bool | `false` | Disable TLS certificate verification for the local endpoint. For an endpoint behind a private CA, set `local_endpoint.tls_ca_file` instead. |
| `local_endpoint.tls_ca_file` | string | — | Path to a PEM file whose certificates plexd trusts for the local endpoint, in addition to the system roots. Mutually exclusive with `local_endpoint.tls_insecure_skip_verify`. Ignored while `url` is empty. No environment variable sets it. See [CA bundle](#ca-bundle). |

> For a step-by-step guide to configuring local endpoints, see [Setting Up Local Endpoint Delivery](../../how-to/local-endpoint-setup.md).

Source: `internal/logfwd/config.go`, `internal/logfwd/filter.go`

---

## audit_fwd

Audit event collection and forwarding.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Enable audit forwarding. Defaults to `true` via zero-value heuristic. |
| `collect_interval` | duration | `5s` | Interval between collection cycles. Minimum: `1s`. |
| `report_interval` | duration | `15s` | Interval between reporting to the control plane. Must be >= `collect_interval`. |
| `batch_size` | int | `500` | Maximum number of audit entries per report batch. Minimum: `1`. |
| `local_endpoint.url` | string | — | HTTPS URL for a local audit forwarding endpoint. Must use `https://` scheme. Empty means not configured. |
| `local_endpoint.secret_key` | string | — | Authentication credential for the local endpoint. Required when `url` is set. Redacted in config dumps. |
| `local_endpoint.tls_insecure_skip_verify` | bool | `false` | Disable TLS certificate verification for the local endpoint. For an endpoint behind a private CA, set `local_endpoint.tls_ca_file` instead. |
| `local_endpoint.tls_ca_file` | string | — | Path to a PEM file whose certificates plexd trusts for the local endpoint, in addition to the system roots. Mutually exclusive with `local_endpoint.tls_insecure_skip_verify`. Ignored while `url` is empty. No environment variable sets it. See [CA bundle](#ca-bundle). |

> For a step-by-step guide to configuring local endpoints, see [Setting Up Local Endpoint Delivery](../../how-to/local-endpoint-setup.md).

Source: `internal/auditfwd/config.go`

---

## wireguard

WireGuard interface and peer management. See [WireGuard Tunnel Management](../networking/wireguard.md).

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `interface_name` | string | `plexd0` | Name of the WireGuard interface. On macOS the kernel names the device `utunN`; this value still keys the device, its UAPI socket (`wg show plexd0`) and the log lines, and a value of the form `utunN` requests that unit. See [macOS controller](../networking/wireguard.md#macos-controller). On Windows the value names the Wintun adapter itself, and its GUID is derived from it: see [Windows controller](../networking/wireguard.md#windows-controller) |
| `listen_port` | int | `51820` | UDP listen port for WireGuard |
| `mtu` | int | `0` | MTU for the WireGuard interface. `0` sizes the interface to the uplink: `plexd up` measures the uplink's path MTU with the STUN servers in `nat.stun_servers` at startup and every 10 minutes, and sets the MTU to the path MTU minus 80 bytes, between `1280` and `1420`. A positive value pins the MTU and turns detection off; `1420` pins the default plexd used before detection. Detection also needs `nat.enabled`. See [MTU detection](../networking/wireguard.md#mtu-detection). |
| `edge_psk` | bool | `true` | Fetch each edge's PSK from the control plane and program it on the peer. An omitted key means enabled; an explicit `false` is preserved. Takes effect only when the WireGuard interface came up. See [Edge PSKs](../networking/wireguard.md#edge-psks). |
| `area_forwarding` | bool | `true` | Let this host forward between its mesh peers as a border Node of its Area. An omitted key means on, so the Domain admin's border mark is enough on a host nobody configured; an explicit `false` opts the host out: plexd declares no `area_forwarding` on its heartbeat, and the control plane counts the host as no border Node, whatever its mark. Only Linux declares the feature, and only while the forwarding switch of the mesh interface can be written or already reads `1`, which plexd checks for every heartbeat. A change of the key takes a restart. See [Declaring the features](../networking/wireguard.md#declaring-the-features). |
| `persistent_keepalive` | duration | `25s` | Keepalive interval written on every mesh peer. It holds open the NAT mapping a node opened by dialing out, and endpoint selection depends on it to try a newly programmed endpoint. `0s` turns the keepalive off, clears one an earlier run left on the device, and turns endpoint selection off, so every peer keeps the first entry of its dial order. Must be a whole number of seconds between `0s` and `65535s`. See [Endpoint selection](../networking/wireguard.md#endpoint-selection). |

WireGuard needs the same PSK on both ends of a tunnel, and the NAT relay forwards the WireGuard packets end to end, so an edge between a plexd that installs edge PSKs and an older plexd fails, direct and relayed, until both ends match. During a rolling upgrade, set `edge_psk: false` on the upgraded nodes, and set it back to `true` (or remove the key) once every node of the Domain runs a plexd that installs edge PSKs. A node with the setting off and its WireGuard interface up logs `edge psk disabled by wireguard.edge_psk` when `plexd up` starts. See [Turning edge PSKs off](../networking/wireguard.md#turning-edge-psks-off).

A Linux node with `area_forwarding: false` logs `area forwarding disabled by wireguard.area_forwarding` when `plexd up` starts, and still declares `area_routes`, so it follows its Area as an ordinary node.

Source: `internal/wireguard/config.go`

---

## nat

STUN-based NAT traversal. See [NAT Traversal via STUN](../networking/nat-traversal.md).

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Enable NAT traversal. `false` also turns mesh MTU detection off, so the WireGuard interface comes up at `1420` unless `wireguard.mtu` pins another value (see [MTU detection](../networking/wireguard.md#turning-detection-off)). Defaults to `true` via zero-value heuristic: a `nat` block that sets none of `stun_servers`, `refresh_interval`, `timeout` and `min_report_interval` is read as enabled, so `enabled: false` alone keeps detection on. Set one of those fields beside it (see [Config](../networking/nat-traversal.md#config)). |
| `stun_servers` | []string | (built-in list) | List of STUN server addresses (host:port), asked in order. In `plexd up` a `stun_servers` the control plane delivers replaces the list for endpoint discovery and the path MTU probe, unless `agent_settings.pinned` names the key (see [Agent Settings](agent-settings.md#the-settings)). |
| `refresh_interval` | duration | `60s` | Interval between STUN binding refreshes. Minimum: `10s`. |
| `timeout` | duration | `5s` | Per-server STUN request timeout |
| `min_report_interval` | duration | `10s` | Floor on the endpoint report cadence derived from the control plane's `stale_after`. A short server-side deadline can otherwise drive STUN queries and endpoint reports above `refresh_interval`; raise this to bound how far the control plane may accelerate the loop. Must be positive. |
| `local_candidates` | bool | `true` | Publish the node's local interface addresses, joined with `wireguard.listen_port`, as endpoint candidates. An omitted key means enabled; an explicit `false` is preserved. Takes effect only when the WireGuard interface came up, and does not depend on `enabled`. Peers still receive this node's peer-observed endpoints, which come from other nodes' handshake reports (see [Peer-observed endpoints](../networking/peer-endpoint-exchange.md#peer-observed-endpoints)). See [Local endpoint candidates](../networking/nat-traversal.md#local-endpoint-candidates). |
| `candidate_interfaces` | []string | `[]` (every eligible interface) | Interface names to publish candidates from. A listed name is published even when its name marks it as virtual (`docker0`, `br-...`). An empty or whitespace-only entry fails validation, also when `enabled` is false. |

`local_candidates` and `candidate_interfaces` are read from the `nat` block only: `plexd up` does not read them from `peer_exchange`. The candidate publisher reports on its own cadence, which follows `stale_after`, `refresh_interval` and `min_report_interval` as the endpoint report does. Peers on the same network reach a published candidate only when UDP `wireguard.listen_port` is open on that local address.

Source: `internal/nat/config.go`

---

## peer_exchange

Peer endpoint discovery and exchange. See [Peer Endpoint Exchange](../networking/peer-endpoint-exchange.md).

Embeds `nat.Config` — inherits all NAT fields.

Source: `internal/peerexchange/config.go`

---

## policy

Network policy enforcement and firewall rules. See [Network Policy Enforcement](../networking/network-policy.md).

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Enable policy enforcement. An omitted key means enabled; an explicit `false` is preserved. Also settable as [`PLEXD_POLICY_ENABLED`](environment-variables.md#plexd-up-variables), which is how a deployment without a config file reaches the opt-out below. On a bridge the key also governs the device rules of user access: with `false` plexd applies none, forwards into the mesh unfiltered what the devices of every provider send, sends no `user_access_policy` in its heartbeat, and serves `tailscale` and `netbird` providers that carry `rules` on macOS and Windows as well. See [Policy and Device Traffic](../bridge/user-access-integration.md#policy-and-device-traffic) |
| `chain_name` | string | `plexd-mesh` | On Linux the prefix of the three nftables base chains in table `inet plexd`, `<chain_name>-input` on the input hook, `<chain_name>-forward` on the forward hook and `<chain_name>-output` on the output hook; on macOS the chain's comment line in the pf anchor, on Windows the prefix of the WFP filter names |
| `open_host_firewall` | bool | `true` | On Linux, let plexd open the paths it forwards in a forward chain of the host firewall that drops them, such as Docker's `ip filter FORWARD`: the [host firewall guard](../networking/host-firewall.md) inserts an accept for each blocked direction where that firewall takes its operator's rules. An omitted key means on; an explicit `false` is preserved and makes the guard only log and report the blocked directions, with reason `opening_disabled`. With `enabled: false` plexd opens nothing whatever this says. macOS and Windows build no guard, so there the key only logs the Info line below |

Policy enforcement needs `CAP_NET_ADMIN`. On Linux it also needs `nf_tables` with the `inet` family and connection tracking, whose modules the kernel loads itself (see [Host Requirements](../networking/nftables-firewall.md#host-requirements)). On macOS it needs root and a pf main ruleset that references `anchor "com.apple/*"`, which Apple's `/etc/pf.conf` does; on Windows it needs Administrator. With enforcement on, `plexd up` probes the backend **before it registers** and exits if the probe fails — a node that cannot install the deny-by-default baseline must not spend a redemption of its bootstrap token first. The failure names the capability and this opt-out:

```
plexd up: firewall baseline pre-flight: policy enforcement needs CAP_NET_ADMIN,
grant it to the container or set policy.enabled: false to run this node without
enforcement: policy: preflight: policy: nftables: probe: netlink receive:
operation not permitted
```

On macOS and Windows that failure names the platform's own requirement instead, with the hints `policy enforcement needs root and a pf main ruleset that references anchor "com.apple/*"` and `policy enforcement needs Administrator`; see [pf & WFP Firewall Controllers](../networking/pf-wfp-firewall.md#error-prefixes).

Grant the capability (see [Kubernetes Deployment](../../how-to/kubernetes-deployment.md)) or set `enabled: false` — or, without a file to set it in, `PLEXD_POLICY_ENABLED=false`. There is no middle setting: a node told to enforce that cannot enforce fails closed rather than joining the mesh unfiltered.

> **Migration:** macOS and Windows had no firewall backend before this release, so
> `policy.enabled: true` — the default — was a silent no-op there. Both platforms now
> enforce: a node without root (macOS) or Administrator (Windows) fails the pre-flight
> instead of starting, and a privileged node also filters traffic addressed to itself,
> which the Linux forward hook never did. Set `policy.enabled: false` before rolling the
> binary forward to keep the previous behaviour, or add rules for the mesh services the
> node hosts.

> **Migration:** `enabled` was previously resolved by a zero-value heuristic that guessed intent from `chain_name`. A `policy` block naming a chain without an `enabled` key was read as *disabled* — such a node ran unenforced and now comes up enforcing, which on a host without `CAP_NET_ADMIN` means it fails the pre-flight instead of starting. A block setting only `enabled: false` was forced back on and now takes effect as written. Spell `enabled` out to be certain of either.

> **Migration:** On Linux the policy now governs mesh traffic addressed to the node,
> not only the traffic the node forwards. A service on the node's mesh IP, a tcp tunnel
> listener included, therefore needs a rule that allows its traffic; a Project's
> allow-all policy is one. The replies to connections the node, or a host behind it,
> opened pass without a rule, through connection tracking, which the kernel turns on for
> the whole host with plexd's first ruleset. `chain_name` now names two chains,
> `<chain_name>-input` and `<chain_name>-forward`, in the new table `inet plexd`, and plexd
> deletes the `ip plexd` table of earlier releases when it installs its first ruleset. Set
> `policy.enabled: false` before rolling the binary forward to keep the old behaviour for
> traffic to the node; that turns the filtering of forwarded traffic off with it. A rollback
> to an earlier binary is clean after a stop. After a crash the two chains stay in place,
> with their default deny, and the earlier binary does not know them, so remove them with
> `nft delete table inet plexd`.
> This release reads the allow-only rule format: a rule carries `log` and no `action`, and
> rules may name IPv6 prefixes. A rule with `action: "allow"`, which the control plane sends
> since plexsphere/plexsphere#1056, still reads as an allow, so the node works against
> today's control plane. A rule with any other `action` rejects its revision, and the node
> keeps the ruleset it enforces. A rule with `log: true` is enforced like any other rule.

> **Migration:** The policy now also governs what the node itself sends over the mesh, on
> Linux, macOS and Windows. The control plane compiles every rule for both ends, so a
> node's ruleset already holds the rules that name it as the source, and plexd now enforces
> them. A connection or datagram the node's own sockets send through the mesh interface
> therefore needs a rule from the node's mesh IP to its destination, unless it is a reply
> to a connection the policy let in. On macOS such replies leave through mirror lines that
> carry tcp, udp and icmp only, so a reply in another protocol, or an ICMP error the Mac
> sends from its own address about traffic it forwards, meets the default deny unless a
> rule allows it. A Project's allow-all policy holds a rule from the node to every mesh
> address. The node-originated traffic that now needs a rule:
>
> - a bridge's ingress and SNI dials to targets on mesh peers;
> - tcp session targets and `direct-tcpip` destinations of the mesh SSH server on mesh peers;
> - `diagnostics.ping_peer` and `diagnostics.traceroute_peer`;
> - mesh DNS forwarding to a resolver behind a bridge.
>
> A destination behind a bridge is not a mesh address, so it needs a rule that names it,
> which the bridge needs to forward the traffic anyway. UDP to port 9, plexd's relay
> liveness probe, passes without a rule on every platform; any local process can send to
> that port over the mesh, and the receiving node's inbound rules still apply. UDP to port
> 7911, plexd's round-trip probe, passes without a rule in both directions. Traffic the
> node forwards into the mesh, from a site-to-site peer or a host behind a bridge, and on
> Linux a container or Pod masqueraded onto the node's mesh address, is not filtered on its
> way out. For what a user access device sends, the note on device rules below applies.
> On Linux `chain_name` now names three chains:
> `<chain_name>-output` on the output hook joins the input and forward chains. There is no
> separate switch for the outbound filtering: `policy.enabled: false`, set before rolling
> the binary forward, is the way out, and it turns the inbound filtering off with it. A rollback to an earlier
> binary is clean after a stop. After a crash the three chains stay in place, and an earlier
> binary neither updates nor removes the output chain, which keeps filtering what the node
> sends by the rules it last held, so remove the table with `nft delete table inet plexd`
> before you start the earlier binary. See
> [Tunnel established but no traffic](../../guide/troubleshooting.md#tunnel-established-but-no-traffic)
> for how to find a packet the node's policy drops on its way out.

> **Migration:** A rule with `log: true` now makes plexd log
> `policy rule allowed connection` for each connection the rule allows, on Linux and macOS,
> at most 5 lines a second with a burst of 50; see
> [Connection logging](../networking/network-policy.md#connection-logging). plexd applies
> the logged rules ahead of the others, which changes nothing that passes or drops. No key
> turns the lines off; `policy.enabled: false` stays the way out of enforcement. On Linux
> plexd binds NFLOG group 28772, and when another process holds that group it logs
> `policy connection logging unavailable, logged rules are enforced without it` and
> enforces the rules without logging them. On Linux without `journalctl`, as in a
> container, plexd forwards the connection lines to the control plane, and its other lines
> stay unforwarded as before. A Windows node logs the connections too, except those it
> forwards. It turns a host-wide filter engine option on while a logged rule is applied,
> records the host's previous setting in `wfp-allow-events.json` under `data_dir` before it
> does, and puts that setting back when no logged rule is left, at shutdown, and at the
> next start after a crash; see
> [Logged rules on Windows](../networking/pf-wfp-firewall.md#logged-rules-on-windows).

> **Migration:** On Linux `nft list table inet plexd` now prints a different ruleset, while
> what the policy admits and drops stays the same. Each chain opens with a guard,
> `iifname != "plexd0" accept` (`oifname` in the output chain), that lets traffic on every
> other interface pass, and the rules behind it carry no `iifname` or `oifname` of their own.
> plexd writes the unlogged allows that name an address as nftables sets, such as
> `ip saddr . ip daddr . meta l4proto . th dport { 10.99.0.0/24 . 10.99.0.1 . tcp . 7010-7020 } counter accept`,
> with one counter per set rule, so those rules no longer have counters of their own.
> Logged rules and the default deny stay rules with their own counters. The sets need
> interval concatenations, in mainline since Linux 5.6. A kernel that refuses them gets the
> rules as a list behind the same guard: plexd logs
> `policy rule sets unavailable, rules are installed as a list` at Warn and writes the list
> until it restarts. There is nothing to configure. A rollback to an earlier binary that
> knows the output chain is clean, after a crash too: it flushes and rewrites the three
> chains when it applies its ruleset, the sets go with the flush, and nothing of this
> release stays. See [Rule Sets](../networking/nftables-firewall.md#rule-sets).

A node with `open_host_firewall: false` logs `host firewall opening disabled by policy.open_host_firewall` at Info when `plexd up` starts, on every platform.

> **Migration:** On Linux plexd now opens the paths it forwards in the host firewall. An
> existing deployment sets no `open_host_firewall`, so after the upgrade a Linux host whose
> firewall drops a path, such as a Docker host whose `ip filter FORWARD` has policy drop,
> gets plexd's accept in that firewall without a configuration change: a rule with the
> comment `plexd forward <in> <out>` at the head of `DOCKER-USER`, or of the base chain that
> drops the path. plexd adds it only while it forwards the path with `policy.enabled` on,
> and removes it when the path stops and when it shuts down. Set
> `open_host_firewall: false` before rolling the binary forward to leave the host firewall
> as it is; plexd then logs each blocked direction with the rule to add. A blocked
> direction plexd does not open goes into the heartbeat's `forwarding_blocked` member,
> which a control plane that predates plexsphere/plexsphere#1228 refuses, so upgrade the
> control plane first. A rollback after a clean stop finds no accept left. After a crash the accepts stay,
> and an earlier binary does not know them; see
> [Downgrade](../networking/host-firewall.md#downgrade).

> **Migration:** On Linux, macOS and Windows a bridge now judges what the devices of its user
> access providers send into the mesh. Their traffic leaves with the bridge's mesh address as
> its source, so the destination cannot tell a device from the bridge, and until now a Policy
> that allowed the bridge allowed every device behind it. Now a device reaches in the mesh only
> what a Policy of the bridge's Project with the source `*`, its provider or the device itself
> allows. A Project's allow-all policy has the source `*` and covers every device. A Policy
> whose source matches the bridge by a label, here called the Policy that allows the bridge,
> covers none. This takes effect without a change of the configuration, as soon as the bridge
> runs this release and the control plane sends the `rules` of its providers, as it does since
> plexsphere/plexsphere#1174. There is no transition mode, so take each bridge that serves user
> access through these steps:
>
> 1. Upgrade the control plane. Once its rollout has finished, write the Policies the devices
>    need. Its
>    [upgrade guide](https://github.com/plexsphere/plexsphere/blob/27d679ef70d027731a76f3057214316f794bcbda/docs/how-to/platform/install-with-helm.md#upgrading-onto-policies-for-user-access-devices)
>    shows how to find what they would lose. A device that uses a service on the bridge's own
>    mesh address needs a Policy whose destination matches the bridge's Node. On a Windows
>    bridge with `policy.enabled` on, no device of a `wireguard` provider reaches such a
>    service whatever the Policies say, as before this release (see
>    [The mesh address on a Windows bridge](../networking/wireguard.md#the-mesh-address-on-a-windows-bridge)).
> 2. Move a `tailscale` or `netbird` provider of a macOS or Windows bridge to a Linux bridge,
>    or admit its devices to a `wireguard` provider instead. On macOS and Windows the vendor's
>    client routes the devices' traffic in user space, where plexd cannot judge it. The control
>    plane sends `rules` for every provider, an empty list when no Policy covers it, so after
>    the upgrade such a provider reads `down` with `policy_not_applied`. plexd then runs
>    `tailscale down` or `netbird down`, which disconnects the client also when plexd did not
>    start it, and an administrator's own session over that client ends with it (see
>    [Device rules on macOS and Windows](../bridge/vpn-providers.md#device-rules-on-macos-and-windows)).
> 3. Upgrade the bridge while it reaches the control plane. The state an earlier plexd stored
>    holds no `rules`, so a bridge that starts from it drops what its devices send into the
>    mesh until its first successful pull.
> 4. Keep the Policy that allows the bridge until `plexctl bridge user-access status` prints
>    `true` under `APPLIES_POLICIES`, and for 30 seconds more. Only then has the control plane
>    opened the destinations of the Policies whose source is a provider or a device. After
>    that, delete it only when nothing else needs it. The bridge needs it for its own
>    connections into the mesh, such as those to the targets of its ingress rules on other
>    Nodes, and so do the hosts behind its site-to-site tunnels.
>
> To keep the old behaviour, `tailscale` and `netbird` providers on macOS and Windows included,
> set `policy.enabled: false` before rolling the binary forward. On a bridge that runs this
> release already, set it and restart plexd. The key turns off all policy filtering of the
> node, not only the device rules. On Linux plexd then opens no path in the host firewall
> either: where that firewall drops forwarded traffic, as on a Docker host, the devices reach
> no other Node until you add the rules plexd logs (see
> [A bridge or border Node forwards nothing through the host firewall](../../guide/troubleshooting.md#a-bridge-or-border-node-forwards-nothing-through-the-host-firewall)).
> While the key is `false`, the control plane opens no destination for a Policy whose source is
> a provider or a device, so keep the Policy that allows the bridge, or create it again. To
> keep enforcement on and still give a provider's devices every Node of the Project, write a
> Policy with the provider as its source, `*` as its destination and the protocol `any`.
>
> Before a rollback to an earlier binary, create the Policy that allows the bridge again if you
> deleted it. An earlier plexd applies no device rule, so every device has the reach of the
> bridge again, and within 30 seconds of its first heartbeat the control plane closes the
> destinations of the Policies whose source is a provider or a device. A clean stop removes the
> device rules. On Linux a plexd that was killed leaves them in the table `inet plexd-devices`.
> An earlier binary neither updates nor removes that table, which goes on judging the
> providers' interfaces by the rules it last held. If `sudo nft list table inet plexd-devices`
> still prints the table after the stop, remove it with
> `sudo nft delete table inet plexd-devices`. macOS and Windows need no such step: an earlier
> binary writes plexd's pf anchor anew at its start, and on Windows the device rules end with
> the process.
>
> See [Policy and Device Traffic](../bridge/user-access-integration.md#policy-and-device-traffic),
> [A user access device reaches no Node](../../guide/troubleshooting.md#a-user-access-device-reaches-no-node)
> and [Downgrade](../networking/nftables-firewall.md#downgrade).

Source: `internal/policy/config.go`

---

## tunnel

Secure tunnel access for services. See [Secure Access Tunneling](../networking/secure-access-tunneling.md).

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Enable secure access tunneling. `false` switches it off whatever other keys the block sets, desktop sessions included: the node then reports them `opted_out` and declines their attaches with `turned_off`. Set `true` beside `max_sessions`: a block that sets `max_sessions` without `enabled` is read as `false` |
| `max_sessions` | int | `10` | Maximum concurrent tunnel sessions |
| `default_timeout` | duration | `30m` | Default session timeout |
| `ssh_listen_addr` | string | — | SSH server listen address. If empty, the SSH server is not started. |
| `host_key_dir` | string | — | Directory for the host key (defaults to `data_dir`) |
| `ssh_sessions_enabled` | bool | `true` | Serve mediated `ssh` sessions (Linux and macOS). `false` settles `ssh` entries with a warning while `tcp` sessions keep working. A Mac upgraded to this release serves ssh sessions unless it sets `ssh_sessions_enabled: false`. See [SSH Sessions](../networking/secure-access-tunneling.md#ssh-sessions) |
| `desktop_sessions_enabled` | bool | `true` | Serve desktop sessions (Linux on amd64 and arm64), in both modes, `current_screen` and `new_desktop`. `false` makes the node report `opted_out` in its [desktop status](api-endpoints.md#desktop-status), so the control plane issues no new desktop session for it, and declines the attaches of those issued before with `turned_off`, while `ssh` and `tcp` sessions keep working. `enabled: false` has the same effect on desktop sessions. The root session helper reads the key from the file too, and the keeper of a kept new desktop reads it again for each later attach. Read at start. When it is `false`, plexd also ends, at its start, the new desktops an earlier start kept. No key turns off one mode alone: a node without a screen declines `current_screen` attaches with `screen_unavailable` and may still start new desktops, so set `false` only on a node that should serve neither. A node that serves desktop sessions and whose WireGuard interface came up also declares the heartbeat feature `desktop_relay` and offers the relayed path through a bridge; `false` withdraws the feature as well (see [Request Payload](heartbeat-service.md#request-payload)). See [Desktop Sessions](../desktop/desktop-sessions.md#configuration) |
| `new_desktop_session` | string | `auto` | The desktop a session of the mode `new_desktop` starts (Linux on amd64 and arm64): `auto` takes the first usable X session that does not start GNOME when the node has Xvfb, and GNOME Shell otherwise; `gnome` takes GNOME Shell; any other value is the name of an X session, the base name of a file in an `xsessions` directory such as `/usr/share/xsessions/xfce.desktop`. An empty value means `auto`. A value that is not `auto`, `gnome` or 1 to 64 letters, digits, `.`, `_`, `+` and `-` starting with a letter or a digit fails validation, even with `enabled: false`. Only the session helper reads it, at each new desktop it starts, so a change needs no restart and counts for the desktops started after it. See [Choosing the desktop](../desktop/desktop-sessions.md#choosing-the-desktop) |
| `session_signing_public_key` | string | — | Standard-base64 Ed25519 key the session helper verifies the tokens of ssh and desktop sessions against. It wins over the key the helper pins from `identity.json` into `/etc/plexd/session-signing-key` on its first run; set it after a Domain signing-key rotation. Read only by Linux's socket-activated session helper; unused on macOS. A malformed value fails validation even with `enabled: false`. See [Trust anchor](../networking/secure-access-tunneling.md#trust-anchor) |

Source: `internal/tunnel/config.go`

---

## bridge

Gateway bridge mode operation. Active when `mode: bridge` and `bridge.enabled: true`. See [Bridge Mode](../bridge/bridge-mode.md).

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `false` | Enable bridge mode |
| `access_interface` | string | `eth1` | Access-side network interface. The kernel name on Linux and macOS (`eth1`, `en1`); on Windows the adapter's friendly name, as `Get-NetAdapter` lists it (`Ethernet`) |
| `access_subnets` | []string | — | Subnets routable via the access interface |
| `enable_nat` | bool | `true` | Enable NAT masquerading on the access interface. On macOS the masquerade is a `nat` rule in plexd's pf anchor; on Windows a WinNAT object scoped to the mesh prefix, which translates what arrives on the mesh adapter. While it is on, a Windows bridge exempts the adapter of each `wireguard` site-to-site tunnel from it with a 169.254 /30 and a NetNat object of its own; on a host that takes no further NetNat object the tunnel reads `setup_failed` with an error that names this key, and `false` serves tunnels without bridge NAT. See [pf & WFP Firewall Controllers](../networking/pf-wfp-firewall.md#nat) and [The NAT exemption of a tunnel](../networking/pf-wfp-firewall.md#the-nat-exemption-of-a-tunnel) |
| `relay_enabled` | bool | `false` | Local consent to relay WireGuard for NAT traversal. The relay listens only when this is `true` and the state pull's `bridge.relay` block carries `enabled: true`, on the block's `listen_port`. Requires `enabled: true`. See [NAT Relay](../bridge/nat-relay.md#consent) |
| `ingress_enabled` | bool | `true` | Local switch for public ingress. Absent or `true`, a bridge serves the state pull's `bridge.ingress` block when the block carries `enabled: true`. `false` opts the host out of ingress rules: plexd serves no ingress rule and opens no listener for one whatever the pull says. The desktop relay has its own switch, `desktop_relay_enabled`, so a bridge with `ingress_enabled: false` still builds the ingress manager for the relay and opens `desktop_relay_tls_port` while its pull carries a relay host, and, for a TLS port other than 443, TCP port 443 for the ACME challenge of the relay host; only with both keys `false` does plexd build no ingress manager and open no public TCP port (see [With Ingress Opted Out](../bridge/desktop-relay.md#with-ingress-opted-out)). A bridge reports which of the two applies with the [ingress status report](../bridge/public-ingress.md#ingress-status-report) (`PUT /v1/nodes/{node_id}/ingress-status`), and the control plane refuses rule creates and updates for a bridge that reported `opted_out`. A bridge that upgrades without the key starts serving the rules the control plane delivers; set `false` before the upgrade to keep it from serving them. `false` alone does not keep the host closed after the upgrade, because the desktop relay is on by default: set `desktop_relay_enabled: false` as well (see the next row). An explicit `true` requires `enabled: true`. plexd reads the key at start, so a change takes effect with a restart. See [Activation](../bridge/public-ingress.md#activation) |
| `desktop_relay_enabled` | bool | `true` | Local switch for the [desktop relay](../bridge/desktop-relay.md), through which the stream of a desktop session can run between the viewer and a Node of the mesh when the direct path does not connect or the session disables it. Absent or `true`, a bridge serves TURN over UDP on `desktop_relay_udp_port`, and TURN over TLS on `desktop_relay_tls_port` under the host the state pull's `bridge.desktop_relay` block names. `false` opts the host out: plexd opens no relay socket and claims no TLS host whatever the pull says. The key alone governs the relay over both transports; `ingress_enabled: false` turns off neither. A bridge reports which of the two applies with the [desktop relay status report](../bridge/desktop-relay.md#desktop-relay-status-report) (`PUT /v1/nodes/{node_id}/desktop-relay-status`), `opted_out` for `false`, and the control plane offers a bridge to a viewer only while its report reads `serving`. A bridge that upgrades without the key binds UDP port 3478 at its first start after the upgrade, and the TLS port once a pull names a relay host; set `false` before the upgrade to keep a host closed. plexd opens neither port in the host's firewall (see [Ports and the Host Firewall](../bridge/desktop-relay.md#ports-and-the-host-firewall)). An explicit `true` outside bridge mode fails the start with `bridge: config: desktop_relay_enabled: true requires bridge mode to be enabled`. plexd reads the key at start, so a change takes effect with a restart. See [Configuration](../bridge/desktop-relay.md#configuration) |
| `desktop_relay_udp_port` | int | `3478` | The UDP port the desktop relay serves TURN on, on every address of the host; 3478 is the port RFC 8656 assigns to TURN over UDP. `0` means the default. A negative value or one above 65535 fails the start of a bridge with `bridge: config: desktop_relay_udp_port: <value> is not 1 to 65535`, also with `desktop_relay_enabled: false`, so a wrong port surfaces before the relay is turned back on. A port another socket holds does not fail the start: the relay logs one Error, reports `bind_failed`, and binds again before each periodic report. See [Ports and the Host Firewall](../bridge/desktop-relay.md#ports-and-the-host-firewall) |
| `desktop_relay_tls_port` | int | `443` | The TCP port the desktop relay serves TURN over TLS on, in the public ingress listener of that port, while the state pull carries a `bridge.desktop_relay` block. The default is the port of HTTPS rather than TURN's 5349, because a network that admits outbound TLS alone admits it on 443. `0` means the default. A negative value or one above 65535 fails the start of a bridge with `bridge: config: desktop_relay_tls_port: <value> is not 1 to 65535`, also with `desktop_relay_enabled: false`. With a port other than 443 the bridge also opens TCP port 443 when no ingress rule holds it and the relay host's ACME directory is one the bridge accepts, because the CA proves the host on 443 (TLS-ALPN-01); a `tcp` ingress rule without `sni_host` on 443 takes the CA's connection, and the host reads `certificate_not_ready` with `acme_challenge_port_taken` (see [Ports and the Host Firewall](../bridge/desktop-relay.md#ports-and-the-host-firewall)). A port below 1024 needs `CAP_NET_BIND_SERVICE` (see [Ports Below 1024](../bridge/public-ingress.md#ports-below-1024)). See [The Relay over TLS](../bridge/desktop-relay.md#the-relay-over-tls) |
| `max_ingress_rules` | int | `20` | The most ingress rules the bridge holds, `tcp` and `udp` rules together; a rule past the bound is not served, with the reason `max_rules` |
| `max_ingress_udp_flows` | int | `1024` | The most flows one `udp` ingress rule holds, a flow being the datagrams of one client address and port and the target's answers to them. At the bound, a datagram of a new client closes the flow whose client sent least recently. `0` means the default. A negative value fails the start of a bridge that serves ingress with `bridge: config: MaxIngressUDPFlows must be positive when ingress is enabled`, and is ignored with `ingress_enabled: false`. See [Forwarding Datagrams](../bridge/public-ingress.md#forwarding-datagrams) |
| `ingress_dial_timeout` | duration | `10s` | Timeout for dialing one target of an ingress rule. It bounds each dial, not the connection, request or client flow the bridge dials for, which moves on to the next target after a failed dial: one of a rule with n targets waits at most n times this timeout (see [Several Targets](../bridge/public-ingress.md#several-targets)). A dial that the node's policy blocks gets no answer and ends when the timeout does; the [ingress status report](../bridge/public-ingress.md#rule-entries) then names it `policy_denied` |
| `user_access_enabled` | bool | `true` | Local switch for user access. Absent or `true`, a bridge serves the user access providers of the state pull's `bridge.user_access` block when the block carries `enabled: true`. `false` opts the host out: plexd builds no user access manager, creates no provider interface and starts no vendor client whatever the pull says, and on Linux removes the `wg-ua-` interfaces an earlier process left behind, and after them its device rules, the table `inet plexd-devices`. A bridge reports which of the two applies with the [user access status report](../bridge/user-access-integration.md#user-access-status-report) (`PUT /v1/nodes/{node_id}/user-access-status`), and the control plane refuses provider creates and updates and device admissions for a bridge that reported `opted_out`. A bridge that upgrades without the key starts serving the providers the control plane delivers; set `false` before the upgrade to keep a host closed. An explicit `true` requires `enabled: true`. plexd reads the key at start, so a change takes effect with a restart. See [Activation](../bridge/user-access-integration.md#activation) |
| `user_access_interface_name` | string | — | Ignored. Each `wireguard` user access provider's interface is named after its id, `wg-ua-` and the last 8 hex digits. See [The Replaced Keys](../bridge/user-access-integration.md#the-replaced-keys) |
| `user_access_listen_port` | int | — | Ignored. Each `wireguard` provider listens on the `listen_port` the state pull delivers |
| `max_access_peers` | int | — | Ignored. The control plane holds each provider's `max_devices` |
| `user_access_provider_type` | string | — | Ignored. The state pull delivers each provider with its `kind` |
| `auth_key_env` | string | — | Ignored. It named the environment variable a Tailscale client read its auth key from, such as `PLEXD_TAILSCALE_AUTH_KEY`, which plexd no longer reads: a `tailscale` provider joins with the key of the Secret its `auth_secret_name` names |
| `setup_key_env` | string | — | Ignored. It named the environment variable a NetBird client read its setup key from, such as `PLEXD_NETBIRD_SETUP_KEY`, which plexd no longer reads: a `netbird` provider joins with the key of the Secret its `auth_secret_name` names |
| `site_to_site_enabled` | bool | `true` | Local switch for site-to-site tunnels. Absent or `true`, a bridge serves the tunnels of the state pull's `bridge.site_to_site` block when the block carries `enabled: true`. `false` opts the host out: plexd builds no site-to-site manager, creates no tunnel interface, starts no `openvpn` process and loads no strongSwan connection whatever the pull says, and removes the tunnel interfaces and the provider files an earlier process left behind. A bridge reports which of the two applies with the [site-to-site status report](../bridge/site-to-site-vpn.md) (`PUT /v1/nodes/{node_id}/site-to-site-status`), and the control plane refuses tunnel creates and updates for a bridge that reported `opted_out`. A bridge that upgrades without the key starts serving the tunnels the control plane delivers; set `false` before the upgrade to keep a host closed. An explicit `true` requires `enabled: true`. Linux bridges serve tunnels of all three kinds and macOS bridges `wireguard` tunnels; an `ipsec` or `openvpn` tunnel on macOS, and on Windows every tunnel, that passes its checks reads `kind_not_served`. plexd reads the key at start, so a change takes effect with a restart. See [Site-to-Site VPN](../bridge/site-to-site-vpn.md) |
| `site_to_site_interface_prefix` | string | — | Ignored. Each tunnel's interface is named after its kind and its id: `wg-s2s-`, `xf-s2s-` or `ov-s2s-` and the last 8 hex digits |
| `site_to_site_listen_port` | int | — | Ignored. Each `wireguard` tunnel listens on the `listen_port` the state pull delivers |
| `max_site_to_site_tunnels` | int | — | Ignored. The control plane holds the bridge's tunnels |
| `tunnel_providers` | []string | — | Ignored. The state pull delivers each tunnel with its `kind`, and plexd serves `wireguard`, `ipsec` and `openvpn` |
| `swanctl_conf_dir` | string | `<run dir>/swanctl` | Directory plexd writes the strongSwan connection file of each `ipsec` tunnel into, `plexd-<id>.conf`; empty means `swanctl` under the [run directory](#platform-defaults), `/var/run/plexd/swanctl` on Linux. The host's `/etc/swanctl/swanctl.conf` must include `<dir>/*.conf`. A value must be an absolute path, checked also outside bridge mode: anything else fails the start with `bridge: config: swanctl_conf_dir: "<value>" is not an absolute path`. See [Tunnel Providers](../bridge/tunnel-providers.md) |
| `acme_cache_dir` | string | `<data_dir>/acme` | Directory of the ACME account key and of the certificates the bridge obtains for `acme` ingress rules and for the desktop relay's host; empty means `<data_dir>/acme`. See [The Cache Directory](../bridge/acme-sni.md#the-cache-directory) |
| `acme_directory_urls` | []string | — | The ACME directories the bridge accepts from the state pull's `bridge.ingress.acme` and `bridge.desktop_relay.acme` members; empty accepts any https directory. A relay host whose directory the list does not name reads `certificate_not_ready` with `acme_directory_not_allowed`. Every entry must be an absolute https URL, also with ingress disabled. See [The ACME Account](../bridge/acme-sni.md#the-acme-account) |

The keys `relay_listen_port`, `max_relay_sessions` and `session_ttl` are removed: the relay's port comes from the state pull, and the relay keeps no session cap or session TTL. A config file that still sets them keeps loading, because unknown keys are ignored, and they have no effect. See [NAT Relay](../bridge/nat-relay.md).

The keys `acme_enabled`, `acme_allowed_hosts`, `acme_email` and `acme_directory_url` are removed as well: an `acme` ingress rule needs no local switch, and the state pull's `bridge.ingress` block names the hosts, the contact and the directory. A config file that still sets them keeps loading, because unknown keys are ignored, and they have no effect. See [ACME and SNI Routing](../bridge/acme-sni.md#local-configuration).

The six user access keys marked ignored above are replaced by what the control plane delivers in the `bridge.user_access` block. They still parse, so a config file written for an older plexd keeps loading, and they have no default, no validation and no effect. In bridge mode plexd names the ones that are set in one Warn at start, `bridge: config: user access keys are ignored, the control plane delivers providers`, with `keys=[...]`.

The four site-to-site keys marked ignored above, `site_to_site_interface_prefix`, `site_to_site_listen_port`, `max_site_to_site_tunnels` and `tunnel_providers`, are replaced by what the control plane delivers in the `bridge.site_to_site` block. They still parse, so a config file written for an older plexd keeps loading, and they have no default, no validation and no effect; a `tunnel_providers` entry is no longer checked either. In bridge mode plexd names the ones that are set in one Warn at start, `bridge: config: site-to-site keys are ignored, the control plane delivers tunnels`, with `keys=[...]` in that order.

Source: `internal/bridge/config.go`

---

## dns

Mesh DNS resolver. See [Mesh DNS](../networking/mesh-dns.md).

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Run the mesh DNS resolver, its forwarding and its registration with the system resolver: systemd-resolved on Linux, configd on macOS, Dnscache on Windows. An omitted key means enabled; an explicit `false` is preserved and is the Node operator's way out: plexd then answers no mesh name, forwards nothing and reverts its registration at start, which on Linux clears the resolver settings of the mesh interface, on macOS removes plexd's keys from configd's dynamic store, and on Windows removes plexd's Name Resolution Policy Table rules and clears the mesh adapter's search list. Also settable as [`PLEXD_DNS_ENABLED`](environment-variables.md#plexd-up-variables). Linux, macOS and Windows run the resolver. See [Stop, Crash and Opt-Out](../networking/mesh-dns.md#stop-crash-and-opt-out). |
| `listen_port` | int | `53` on Windows, `5354` elsewhere | UDP and TCP port the resolver listens on, on the Node's own mesh IP on Linux and on `127.0.0.1` on macOS and Windows. `0` reads as the default. On Windows the Name Resolution Policy Table sends queries to port 53 only, so any other port binds but leaves the resolver unregistered. Must be between `1` and `65535` while `enabled` is true, on every platform. |

The resolver answers the mesh names of the Node's Domain, which the `dns` block of the state pull carries, and only to the Node itself. It also answers the DNS records the Domain and its Projects define, which the same block carries. It forwards the names of the forward zones that the block's `forwarding` member names to the resolvers listed with them, and with a catch-all every other name outside the mesh zones to the catch-all resolvers, and relays their reply. The Node's Domain or Project chooses the forward zones and the resolvers. No key controls the records or the forwarding on their own: `dns.enabled: false` turns the names, the records and the forwarding off together. On a Linux host with systemd-resolved 246 or newer, plexd registers the Domain's zones, its search domain and the forward zones on the mesh interface, so the host asks plexd for those zones and resolves every other name as before. With a catch-all, plexd also makes the mesh interface the host's default DNS route, so the host asks plexd for every name no other link's domain matches; see [Forwarding](../networking/mesh-dns.md#forwarding). On macOS, plexd writes the same zones, search domain and forward zones into configd's SystemConfiguration dynamic store with `/usr/sbin/scutil`, as entries that name the resolver's address, `127.0.0.1` on macOS because a Mac cannot reach its own utun mesh IP, and its port, and are bound to no interface, and mDNSResponder takes its per-domain resolvers from there. With a catch-all, plexd also writes a default-resolver entry ordered ahead of the primary network service. macOS keeps the primary service's resolver as a second default resolver, and whether it ever asks that resolver for a name the catch-all should take was not measured; see [Registration on macOS](../networking/mesh-dns.md#registration-on-macos). On Windows, plexd writes the same zones, search domain and forward zones as rules of the Name Resolution Policy Table in the registry, which name `127.0.0.1`, and the DNS Client (`Dnscache`) sends the names under them to the resolver on port 53. It writes the rules into the Group Policy store too where Group Policy configures the table, and sets the search domain as the mesh adapter's search list. With a catch-all, plexd also writes a rule for `.`, which takes every name no more specific rule matches, the host's DHCP suffixes and the names of its Active Directory domain included; see [Registration on Windows](../networking/mesh-dns.md#registration-on-windows). Without a usable systemd-resolved the resolver still answers on `<mesh IP>:<listen_port>`, on macOS without `/usr/sbin/scutil` on `127.0.0.1:<listen_port>`, and on Windows with a `listen_port` other than 53 on `127.0.0.1:<listen_port>`, and plexd logs that address; for Linux see [Hosts without systemd-resolved](../networking/mesh-dns.md#hosts-without-systemd-resolved). A port that another program holds logs `mesh dns listener cannot bind, mesh names are not answered` at start, and plexd runs on without the resolver.

> **Migration:** plexd answered no mesh name before this release. After the upgrade a Linux
> Node listens on `<mesh IP>:5354`, UDP and TCP, and registers its Domain's zones with
> systemd-resolved on the mesh interface, with no config change. A control plane that does
> not send the `dns` block yet leaves the resolver without names, and plexd registers
> nothing. Set `dns.enabled: false` before rolling the binary forward to turn the resolver
> off. plexd then answers no mesh name and registers nothing, but it clears the resolver
> settings of the mesh interface at every start, which earlier versions never set.
> A Node starts answering the Domain's records with the upgrade too, as soon as its control
> plane serves them in the `dns` block, with no config change. A block without `records`
> leaves the resolver with the names alone.
> A Node whose Domain or Project already holds a forwarding setting starts forwarding with
> the upgrade, with no config change: it registers the forward zones on the mesh interface,
> and with a catch-all it becomes the host's default DNS route, so every name no other
> link's domain matches goes to the catch-all resolvers. A control plane that does not send
> the `forwarding` member leaves the Node without forwarding. Set `dns.enabled: false` before
> rolling the binary forward to turn the forwarding off; that turns the mesh names off with it.
> A macOS Node runs the resolver from this release on: with the upgrade it listens on
> `127.0.0.1:5354`, UDP and TCP, and registers its Domain's zones, its search domain and the
> forward zones with configd, and with a catch-all a default-resolver entry, with no config
> change. `dns.enabled: false` set before the upgrade keeps the resolver off. A rollback to an
> earlier binary is clean after a stop, which removes plexd's keys from the dynamic store.
> After a kill the earlier binary never removes them, because it does not know them, so they
> stay until a reboot or until `sudo scutil` removes them: `remove` each key that
> `list State:/Network/Service/plexd-meshdns-.*/DNS` names. With a catch-all, every name the
> default entry takes fails meanwhile.
> A Windows Node runs the resolver from this release on: with the upgrade it listens on
> `127.0.0.1:53`, UDP and TCP, and writes Name Resolution Policy Table rules for its Domain's
> zones, its search domain and the forward zones, and with a catch-all a rule for `.`, with no
> config change. It sets the search domain on the mesh adapter's search list.
> `dns.enabled: false` set before the upgrade keeps the resolver off. A `dns.listen_port`
> other than 53 leaves the resolver unregistered on Windows, and a program that already holds
> port 53 on `127.0.0.1` makes the bind fail; either way plexd runs on without mesh names. A rollback to
> an earlier binary is clean after a stop, which removes plexd's rules and clears the search
> list. After a kill the earlier binary never removes the rules, which go at the next reboot
> or with `reg delete`, nor the search list, which stays on the adapter until removed by hand:
> `Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$((Get-NetAdapter -Name plexd0).InterfaceGuid)" -Name SearchList -Value ""`.
> With a catch-all, every name fails until the rules are gone.

Source: `internal/meshdns/config.go`

---

## uplink

Consent to serve the uplink role the state pull assigns, and the local bounds of that role. See [Uplink Node](../networking/uplink-node.md). Reaching the control plane through another node's uplink role is configured under [`api.uplinks`](#uplink-nodes) and [`api.discovery`](#uplink-discovery).

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `false` | Consent to serve a role the pull assigns. Without it plexd serves no role and reports `not_consented` when the pull assigns one, with a Warn. With it, a pull that assigns a role makes plexd bind a TLS `CONNECT` listener on the role's port that reaches only the control plane and the role's destinations. |
| `allowed_sources` | list | `[]` | At most 32 prefixes without host bits. The listener admits only the part of the pull's ranges that lies inside them. Empty applies no local bound. |
| `access_keys` | list | `[]` | At most 8 keys the listener accepts beside the pull's, each a `name` (the user-id a client sends: not empty, no `:`, not used twice) and a `secret_file`. With `enabled: true`, `plexd up` reads each file once at start and stops when one cannot be read or holds a secret that is not 32 to 256 bytes of 0x21 to 0x7E. No secret is written inline. |
| `announce` | bool | `true` | While a role is served, answer the mDNS queries for the service type `_plexd-uplink._tcp` on the node's links, never on the mesh interface, so that nodes of the site can [discover](#uplink-discovery) the listener. The answers name the node's id, the listener's port and fingerprint, the control plane's `host:port` and the addresses of the status report. `false` answers nothing. It counts only with `enabled: true`. |

With `enabled: false` the section changes nothing and the secret files are not read. The listener's TLS key is `<data_dir>/uplink-tls.key`, generated at first use with mode 0600. On Linux, plexd up hands the listener's port and effective sources to the [host firewall guard](../networking/host-firewall.md#the-input-port), which opens them under `policy.open_host_firewall`. The guard opens nothing for the mDNS answers of `announce`: they need UDP 5353 inbound and outbound on the node's links, which the host's firewall has to allow.

Source: `internal/uplink/config.go`

---

## time_server

Consent to serve time to other machines while the state pull marks the node as a time server. See [Time Server](../networking/time-server.md).

```yaml
time_server:
  enabled: false
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | `true` lets a marked node answer time queries at UDP port 123 on every address of the host while a delivered `ntp_servers` list is in force. `false` keeps the port closed on every address but `127.0.0.1`, and plexd reports `opted_out` while the pull marks the node. An omitted key reads as `true`, also without a config file. `PLEXD_TIME_SERVER_ENABLED` overrides it. |

With the default, a marked node answers other machines without a change on the host. Set `enabled: false` on a host that must not. The switch opens and closes nothing in a firewall: a mesh peer needs a Policy that allows UDP port 123 to the node, and any other machine a host firewall that lets it in. The [host firewall guard](../networking/host-firewall.md) does not open the port.

The switch leaves `127.0.0.1` alone: while a delivered `ntp_servers` list is in force, programs on the host find plexd there on UDP port 123 with either value. To keep plexd off the port altogether, name `ntp_servers` in [`agent_settings.pinned`](#agent-settings). The section takes no servers and no port: the control plane delivers the servers, and the port is always 123. A change takes effect at the next start.

Source: `internal/timeserver/config.go`

---

## agent_settings

The host's say over the settings the control plane delivers in the state pull's `agent_settings` block: the log level, the heartbeat and reconcile intervals, the proxy, the uplink choice, the discovery switch, the STUN servers and the NTP servers. A delivered value overrides the flag, the variable, the file and the default of its key while `plexd up` runs, unless this section pins the key or refuses delivered settings. See [Agent Settings](agent-settings.md).

```yaml
agent_settings:
  accept: true
  pinned: [proxy]
  trial_timeout: 5m
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `accept` | bool | `true` | Consent to delivered settings. `false` refuses every delivered setting: plexd applies none, reports `accepts: false` and each delivered key as `refused`, and removes its stored agent settings at start. An omitted key reads as `true`, also without a config file. `PLEXD_AGENT_SETTINGS_ACCEPT` overrides it. |
| `pinned` | list | `[]` | The keys the host keeps its own value for: `log_level`, `heartbeat_interval`, `reconcile_interval`, `proxy`, `uplink_choice`, `discovery_enabled`, `stun_servers` or `ntp_servers`, each at most once. plexd has no NTP servers of its own, so a host that pins `ntp_servers` uses none and leaves UDP port 123 to other programs. plexd reports a pinned key the block delivers as `pinned`. `PLEXD_AGENT_SETTINGS_PINNED` replaces the list. |
| `trial_timeout` | duration | `2m` | How long a delivered change of `proxy`, `uplink_choice` or `discovery_enabled` has to prove itself with a successful state pull before plexd rolls it back, from `30s` to `1h`. It has no flag and no variable. |

A change of the section takes effect at the next start. Validation refuses a `pinned` entry outside the eight keys with `agentsettings: config: pinned[<i>]: "<key>" is not a setting key`, an entry listed twice with `agentsettings: config: pinned[<i>]: "<key>" is listed twice`, and a `trial_timeout` outside its bounds with `agentsettings: config: trial_timeout: <duration> is outside 30s to 1h`. `plexd up` logs the effective `accept` and `pinned` as `agent_settings_accepted` and `agent_settings_pinned` in its startup line `starting plexd`.

Source: `internal/agentsettings/config.go`

---

## Complete Annotated Example

```yaml
# /etc/plexd/config.yaml — Complete example with all sections

mode: node          # "node" or "bridge" (default: node)
log_level: info     # debug | info | warn | error (default: info)
data_dir: /var/lib/plexd  # persistent data directory (default: /var/lib/plexd)

api:
  base_url: https://api.plexsphere.com  # required
  tls_insecure_skip_verify: false
  # tls_ca_file: ""          # PEM bundle added to the system roots; empty = system roots only
  # pinned_keys: []          # at most 8 SHA-256 pins of the control plane's keys; needs https
  # proxy_url: ""            # http or https proxy for the control plane; empty = direct connection
  # proxy_ca_file: ""        # PEM bundle for an https proxy, added to the system roots
  # proxy_password_file: ""  # file whose content replaces the password in proxy_url
  # uplinks:                 # uplink Nodes to reach the control plane through; needs https
  #   - node_id: 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1
  #     addresses: [192.0.2.10]  # 1 to 8, dialed in order
  #     port: 8443
  #     priority: 100            # 0 to 65535, lower first (default: 100)
  #     fingerprint: "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio="  # SHA-256 of the listener key's SPKI
  #     access_key:              # optional
  #       name: site-a
  #       secret_file: /etc/plexd/uplink-site-a.key
  # discovery:               # DNS-SD and mDNS discovery of uplink Nodes (_plexd-uplink._tcp); needs https
  #   enabled: true            # false turns it off (default: on)
  connect_timeout: 10s
  request_timeout: 30s
  sse_idle_timeout: 90s
  sse_reprobe_interval: 10m

registration:
  # project_id: ""            # platform project UUID (required for registration)
  # resource_handle: ""       # platform resource handle (required for registration)
  # requested_resource_id: "" # optional resource id override
  token_file: /etc/plexd/bootstrap-token
  token_env: PLEXD_BOOTSTRAP_TOKEN
  # token_value: ""          # direct token override
  use_metadata: false
  metadata_token_path: /plexd/bootstrap-token
  metadata_timeout: 2s
  max_retry_duration: 5m

heartbeat:
  interval: 30s              # also paces the handshake report

reconcile:
  interval: 60s              # min: 1s

node_api:
  socket_path: /var/run/plexd/api.sock
  http_enabled: false
  http_listen: 127.0.0.1:9100
  # http_token_file: ""
  debounce_period: 5s
  shutdown_timeout: 5s

health:
  enabled: true              # dedicated /healthz + /readyz listener (default: true)
  listen: "127.0.0.1:9101"   # loopback: the endpoints are unauthenticated

actions:
  enabled: true
  rollouts_enabled: true     # false refuses hooks the control plane rolls out
  hooks_dir: /etc/plexd/hooks
  max_concurrent: 5          # min: 1
  max_action_timeout: 10m    # min: 10s
  max_output_bytes: 1048576  # min: 1024 (1 MiB)

upgrade:
  release_base_url: https://github.com/plexsphere/plexd/releases/download
  signing_identity_regexp: '^https://github\.com/plexsphere/plexd/\.github/workflows/release\.yml@refs/tags/v.+$'
  signing_issuer: https://token.actions.githubusercontent.com
  # trusted_root_path: ""    # empty = embedded Sigstore public-good root

integrity:
  enabled: true              # an explicit false survives defaulting
  # binary_path: ""          # empty = the running executable, symlinks resolved
  # hooks_dir: ""            # opt-in; empty = no hooks sweep and no watcher
  verify_interval: 5m        # min: 30s
  watch_enabled: true        # an explicit false survives defaulting

metrics:
  enabled: true
  collect_interval: 15s      # min: 5s
  report_interval: 60s       # min: 10s, >= collect_interval
  batch_size: 100            # min: 1
  # local_endpoint:
  #   url: https://metrics.local:9090/ingest
  #   secret_key: local-metrics-token
  #   tls_insecure_skip_verify: false
  #   tls_ca_file: ""        # PEM bundle added to the system roots for this endpoint

log_fwd:
  enabled: true
  collect_interval: 10s      # min: 5s
  report_interval: 30s       # >= collect_interval
  batch_size: 200            # min: 1
  # file_patterns:
  #   - /var/log/app/*.log
  # filter:
  #   min_severity: warning
  #   include_units:
  #     - sshd.service
  #     - plexd              # the daemon itself on macOS and Windows
  #   exclude_units:
  #     - cron.service
  # local_endpoint:
  #   url: https://logs.local:9090/ingest
  #   secret_key: local-logs-token
  #   tls_insecure_skip_verify: false
  #   tls_ca_file: ""        # PEM bundle added to the system roots for this endpoint

audit_fwd:
  enabled: true
  collect_interval: 5s       # min: 1s
  report_interval: 15s       # >= collect_interval
  batch_size: 500            # min: 1
  # local_endpoint:
  #   url: https://audit.local:9090/ingest
  #   secret_key: local-audit-token
  #   tls_insecure_skip_verify: false
  #   tls_ca_file: ""        # PEM bundle added to the system roots for this endpoint

wireguard:
  interface_name: plexd0
  listen_port: 51820
  # mtu: 0                  # 0 = sized to the uplink; a positive value pins it
  # edge_psk: true          # false during a rolling upgrade, until every node installs edge PSKs
  # area_forwarding: true   # default on; false opts this host out of forwarding as a border Node
  # persistent_keepalive: 25s  # 0s turns the keepalive and endpoint selection off

nat:
  enabled: true              # false also turns mesh MTU detection off
  # stun_servers:            # default built-in list
  refresh_interval: 60s      # min: 10s
  timeout: 5s
  min_report_interval: 10s   # floor on the stale_after-driven cadence
  # local_candidates: true   # false publishes no local endpoint candidates
  # candidate_interfaces: [] # empty = every eligible interface; read from nat only

peer_exchange:
  enabled: true
  refresh_interval: 60s
  timeout: 5s

policy:
  enabled: true              # needs CAP_NET_ADMIN (Linux), root (macOS) or Administrator (Windows); false to run unenforced
  chain_name: plexd-mesh
  # open_host_firewall: true # default on (Linux); false only logs and reports what the host firewall drops

tunnel:
  enabled: true
  max_sessions: 10
  default_timeout: 30m
  # ssh_listen_addr: ""       # empty = SSH server not started
  # host_key_dir: ""         # defaults to data_dir
  # ssh_sessions_enabled: true         # false refuses mediated ssh sessions (Linux, macOS)
  # desktop_sessions_enabled: true     # false refuses desktop sessions, both modes, and reports opted_out (Linux amd64, arm64)
  # new_desktop_session: auto          # auto, gnome or the name of an X session (Linux amd64, arm64)
  # session_signing_public_key: ""     # empty = the session helper pins identity.json's key (Linux socket-activated helper only; unused on macOS)

dns:
  enabled: true              # mesh DNS resolver (Linux, macOS, Windows); false answers no mesh name, forwards nothing and registers nothing
  listen_port: 5354          # UDP and TCP on the node's mesh IP (127.0.0.1 on macOS); Windows defaults to 53 on 127.0.0.1 and registers no other port

# uplink:                    # consent to serve the uplink role the pull assigns
#   enabled: true
#   allowed_sources:          # empty = the pull's ranges alone
#     - 192.168.10.0/24
#   access_keys:              # keys accepted beside the pull's
#     - name: site-local
#       secret_file: /etc/plexd/uplink-site-local.key
#   announce: true            # answer mDNS queries for the listener (default: true)

# time_server:               # consent to serve time to other machines while the pull marks the node
#   enabled: true             # false answers at 127.0.0.1 alone (default: true)

# agent_settings:            # the host's say over settings the control plane delivers
#   accept: true              # false refuses every delivered setting (default: true)
#   pinned: []                # keys the host keeps its own value for, e.g. [proxy, log_level]
#   trial_timeout: 2m         # 30s to 1h; a delivered path change is rolled back without a pull in time

# bridge:                    # uncomment for bridge mode
#   enabled: true
#   access_interface: eth1
#   access_subnets:
#     - 10.0.0.0/24
#   enable_nat: false
#   relay_enabled: false
#   ingress_enabled: true    # false opts this host out of ingress rules
#   desktop_relay_enabled: true  # false opts this host out of the desktop relay
#   desktop_relay_udp_port: 3478  # TURN over UDP, on every address of the host
#   desktop_relay_tls_port: 443   # TURN over TLS, while the pull names a relay host
#   user_access_enabled: true  # false opts this host out of user access
#   site_to_site_enabled: true  # false opts this host out of site-to-site tunnels
#   swanctl_conf_dir: ""     # empty = <run dir>/swanctl; include <dir>/*.conf in /etc/swanctl/swanctl.conf
#   acme_cache_dir: ""       # empty = <data_dir>/acme
#   acme_directory_urls: []  # empty accepts any https ACME directory
```

## See Also

- [Environment Variables Reference](environment-variables.md) — All `PLEXD_*` environment variable overrides
- [Agent Settings](agent-settings.md): the settings the control plane delivers, and how the host pins or refuses them
- [CLI Reference](cli.md) — Command-line interface and global flags
- [Architecture and Concepts](../../concepts.md) — Subsystem map and startup lifecycle
