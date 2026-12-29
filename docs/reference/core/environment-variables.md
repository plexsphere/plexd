---
title: Environment Variables Reference
package: cmd/plexd
feature: PXD-0025
---

# Environment Variables Reference

plexd supports environment variable overrides for configuration. Variables are applied at different stages during startup and follow a strict precedence order. A config file is not required — flags and environment variables alone can run plexd, with defaults filling every field neither supplies (see [Running without a config file](configuration.md#running-without-a-config-file)).

## Global Variables (all commands)

These variables are read via `envOrDefault()` in `cmd/plexd/cmd/root.go` and apply to all plexd commands. `PLEXD_LOG_LEVEL` is not among them: only `plexd up` reads it (see [plexd up Variables](#plexd-up-variables)).

| Variable | Default | Description |
|----------|---------|-------------|
| `PLEXD_CONFIG` | `/etc/plexd/config.yaml` (Linux) | Path to the configuration file. Equivalent to `--config`. Per platform; see [Platform defaults](configuration.md#platform-defaults). |
| `PLEXD_API` | — | Control plane API URL. Equivalent to `--api`. |
| `PLEXD_MODE` | — | Operating mode: `node` or `bridge`. Equivalent to `--mode`. |
| `PLEXD_PROJECT_ID` | — | Platform project UUID for registration. Overrides `registration.project_id`. Equivalent to `--project-id`. |
| `PLEXD_RESOURCE_HANDLE` | — | Platform resource handle for registration. Overrides `registration.resource_handle`. Equivalent to `--resource-handle`. |
| `PLEXD_REQUESTED_RESOURCE_ID` | — | Resource ID override for registration. Overrides `registration.requested_resource_id`. Equivalent to `--requested-resource-id`. |

## plexd up Variables

These variables are read by `applyEnvOverrides()` in `cmd/plexd/cmd/up.go` and only apply to the `plexd up` command. `PLEXD_LOG_LEVEL` applies to `plexd up` only as well, but `loadMergedConfig()` reads it, right after `--log-level`. There are five exceptions: `PLEXD_API_TLS_CA_FILE`, `PLEXD_API_PINNED_KEYS`, `PLEXD_API_PROXY`, `PLEXD_API_PROXY_CA_FILE` and `PLEXD_API_PROXY_PASSWORD_FILE` are read by `applyAPIEnvOverrides()` in `cmd/plexd/cmd/root.go`, which `applyEnvOverrides()` and `plexd join` both call, so they apply to `plexd join` as well. They override YAML config values but are themselves overridden by CLI flags.

| Variable | Config field | Description |
|----------|-------------|-------------|
| `PLEXD_LOG_LEVEL` | `log_level` | Log level: `debug`, `info`, `warn`, `error`. Read by `loadMergedConfig()`, not by `envOrDefault()` or `applyEnvOverrides()`: a non-empty `--log-level` wins over it, and a non-empty value wins over the file's `log_level`. With neither set, the file's `log_level` applies, and `info` without one. A name outside the four logs at `info`. A delivered `log_level` replaces it while `plexd up` runs, unless `agent_settings` pins the key or refuses delivered settings (see [Agent Settings](agent-settings.md)). |
| `PLEXD_BOOTSTRAP_TOKEN_FILE` | `registration.token_file` | Path to the bootstrap token file |
| `PLEXD_API_TLS_CA_FILE` | `api.tls_ca_file` | Path to a PEM file whose certificates plexd trusts for the control plane, in addition to the system roots. A non-empty value replaces the file's `api.tls_ca_file`; an empty or unset one leaves it. `plexd join` reads it too. The mutual exclusion with `api.tls_insecure_skip_verify` is checked on the merged value, so setting it while the file sets `tls_insecure_skip_verify: true` stops `plexd up` and `plexd join` at startup. No variable sets `local_endpoint.tls_ca_file`. See [CA bundle](configuration.md#ca-bundle). |
| `PLEXD_API_PINNED_KEYS` | `api.pinned_keys` | Comma-separated pins of the control plane's keys, each the SHA-256 of a certificate's SubjectPublicKeyInfo in padded standard base64. A value that is not blank replaces the file's `api.pinned_keys` with its entries, each trimmed of blanks; an unset, empty or blank one leaves the list. An empty entry is kept, so `<pin>,` gives two entries and validation refuses the second as `api: config: pinned_keys[1]: …`. `plexd join` reads it too. The control plane's join commands write it into `/etc/plexd/environment`. See [Control plane key pins](configuration.md#control-plane-key-pins). |
| `PLEXD_API_PROXY` | `api.proxy_url` | URL of the HTTP proxy that plexd reaches the control plane through. A non-empty value replaces the file's `api.proxy_url`, and a non-empty `--api-proxy` replaces both. `plexd join` reads it too. The URL can hold a password, so `--help` does not print it as the flag's default, as it does with `PLEXD_API`. See [HTTP proxy](configuration.md#http-proxy). |
| `PLEXD_API_PROXY_CA_FILE` | `api.proxy_ca_file` | Path to a PEM file whose certificates plexd trusts for an `https` proxy, in addition to the system roots. A non-empty value replaces the file's `api.proxy_ca_file`. `plexd join` reads it too. |
| `PLEXD_API_PROXY_PASSWORD_FILE` | `api.proxy_password_file` | Path to a file whose content replaces the password in the proxy URL. A non-empty value replaces the file's `api.proxy_password_file`. `plexd join` reads it too. |
| `PLEXD_ACTIONS_ENABLED` | `actions.enabled` | Enable/disable action execution. Parsed with Go's `strconv.ParseBool`: `1`, `t`, `T`, `true`, `TRUE`, `True` enable; `0`, `f`, `F`, `false`, `FALSE`, `False` disable. Any other value is ignored with a warning and leaves `actions.enabled` as the file or the default set it. Required to enable it on the file-less path, where `actions.enabled` defaults to `false`. |
| `PLEXD_ACTIONS_ROLLOUTS_ENABLED` | `actions.rollouts_enabled` | Accept or refuse the hooks the control plane rolls out. Parsed with `strconv.ParseBool`, like `PLEXD_ACTIONS_ENABLED`: `0`, `f`, `F`, `false`, `FALSE` and `False` are the node owner's veto, and plexd removes every rolled-out hook at start and fetches none; `1`, `t`, `T`, `true`, `TRUE` and `True` accept rolled-out hooks. Any other value is ignored with the warning `invalid PLEXD_ACTIONS_ROLLOUTS_ENABLED, leaving actions.rollouts_enabled unchanged` and leaves the setting as the file or the default set it. Unlike `actions.enabled`, it defaults to `true` on the file-less path too. |
| `PLEXD_HOOKS_ENABLED` | `integrity.watch_enabled` | Enable/disable the integrity verifier's inotify watch of `integrity.hooks_dir`, which re-runs the hooks sweep when a file there changes. Values: `true`, `1` to enable; any other non-empty value disables it, and an unset variable leaves the file's value. It has no effect where neither `integrity.hooks_dir` nor `PLEXD_HOOKS_DIR` names a directory, and it does not touch `HookWatcher`'s watch of `actions.hooks_dir`, which runs regardless. |
| `PLEXD_HOOKS_DIR` | `actions.hooks_dir`, `integrity.hooks_dir` | Directory for hook scripts. Sets both `actions.hooks_dir` and `integrity.hooks_dir`, so it also switches on the integrity sweep of that directory on every pass and, unless `integrity.watch_enabled` is `false`, its watch. Setting only `actions.hooks_dir` in the file switches on neither. See [integrity](configuration.md#integrity). |
| `PLEXD_ACTIONS_MAX_CONCURRENT` | `actions.max_concurrent` | Maximum number of concurrent actions (integer) |
| `PLEXD_NODE_API_SOCKET` | `node_api.socket_path` | Unix socket path, or the named pipe name on Windows |
| `PLEXD_NODE_API_HTTP_ENABLED` | `node_api.http_enabled` | Enable/disable the HTTP listener. Values: `true`, `1` to enable. |
| `PLEXD_NODE_API_HTTP_LISTEN` | `node_api.http_listen` | HTTP listen address, e.g. `127.0.0.1:9100` |
| `PLEXD_POLICY_ENABLED` | `policy.enabled` | Enable/disable network policy enforcement. Parsed with `strconv.ParseBool`, like `PLEXD_ACTIONS_ENABLED`; any other value is ignored with a warning and leaves `policy.enabled` as the file or the default set it. Setting it to `false` is how a container without `CAP_NET_ADMIN` gets past the firewall pre-flight without mounting a config file. |
| `PLEXD_HEALTH_ENABLED` | `health.enabled` | Enable/disable the health listener. Parsed with `strconv.ParseBool`; an unparseable value is ignored with a warning. Turning the listener off leaves the probe target unbound — remove the probes as well, or the kubelet restarts the container in a loop. |
| `PLEXD_HEALTH_LISTEN` | `health.listen` | Health listen address, e.g. `0.0.0.0:9101`. Applied verbatim: an address that cannot be bound fails at startup with the bind error, not a config-validation error. Needed by a Pod-network deployment, where the kubelet dials the Pod IP and the `127.0.0.1:9101` default answers nothing. The endpoints are unauthenticated, so widening the bind is a deliberate choice — see [health](configuration.md#health). |
| `PLEXD_DNS_ENABLED` | `dns.enabled` | Turn the mesh DNS resolver and its registration with the system resolver, systemd-resolved on Linux, configd on macOS and Dnscache on Windows, on or off. Parsed with `strconv.ParseBool`, like `PLEXD_POLICY_ENABLED`: `1`, `t`, `T`, `true`, `TRUE` and `True` enable it; `0`, `f`, `F`, `false`, `FALSE` and `False` disable it. Any other value is ignored with the warning `invalid PLEXD_DNS_ENABLED, leaving dns.enabled unchanged` and leaves `dns.enabled` as the file or the default set it. `false` is the Node operator's way out without editing the config file. See [Mesh DNS](../networking/mesh-dns.md). |
| `PLEXD_TIME_SERVER_ENABLED` | `time_server.enabled` | Allow or refuse to serve time to other machines while the control plane marks the node as a time server. Parsed with `strconv.ParseBool`, like `PLEXD_POLICY_ENABLED`: `1`, `t`, `T`, `true`, `TRUE` and `True` allow it; `0`, `f`, `F`, `false`, `FALSE` and `False` refuse it. Any other value is ignored with the warning `invalid PLEXD_TIME_SERVER_ENABLED, leaving time_server.enabled unchanged` and leaves `time_server.enabled` as the file or the default set it. `false` does not close `127.0.0.1`: programs on the host still find plexd there while a delivered `ntp_servers` list is in force. Unlike `actions.enabled`, it defaults to `true` on the file-less path too. See [Time Server](../networking/time-server.md). |
| `PLEXD_AGENT_SETTINGS_ACCEPT` | `agent_settings.accept` | Accept or refuse the settings the control plane delivers. Parsed with `strconv.ParseBool`, like `PLEXD_ACTIONS_ENABLED`: `0`, `f`, `F`, `false`, `FALSE` and `False` refuse every delivered setting; `1`, `t`, `T`, `true`, `TRUE` and `True` accept them. Any other value is ignored with the warning `invalid PLEXD_AGENT_SETTINGS_ACCEPT, leaving agent_settings.accept unchanged` and leaves the setting as the file or the default set it. Unlike `actions.enabled`, it defaults to `true` on the file-less path too. See [Agent Settings](agent-settings.md#local-configuration). |
| `PLEXD_AGENT_SETTINGS_PINNED` | `agent_settings.pinned` | Comma-separated setting keys the host keeps its own value for: `log_level`, `heartbeat_interval`, `reconcile_interval`, `proxy`, `uplink_choice`, `discovery_enabled`, `stun_servers`, `ntp_servers`. A value that is not blank replaces the file's `agent_settings.pinned` with its entries, each trimmed of blanks, as `PLEXD_API_PINNED_KEYS` does; an unset, empty or blank one leaves the list. An empty entry is kept, so `proxy,` gives two entries and validation refuses the second as `agentsettings: config: pinned[1]: "" is not a setting key`. `agent_settings.trial_timeout` has no variable. |

The control-plane client does not read `HTTPS_PROXY` and `NO_PROXY`, in upper or lower case. Only `api.proxy_url`, `PLEXD_API_PROXY` and `--api-proxy` select its proxy, and in `plexd up` a `proxy` the control plane delivers, which overrides all three (see [Agent Settings](agent-settings.md)). plexd logs one line at start when `HTTPS_PROXY` or `https_proxy` is set and none of the three is (see [HTTP proxy](configuration.md#http-proxy)). Other HTTP clients in plexd do follow `HTTPS_PROXY` and `NO_PROXY`: the upgrade download, a bridge's ACME client, and the reporters of the local endpoints.

## Bootstrap Token Variable

| Variable | Config field | Description |
|----------|-------------|-------------|
| `PLEXD_BOOTSTRAP_TOKEN` | `registration.token_env` | The bootstrap token value. Read by the registration subsystem at runtime via the environment variable name configured in `registration.token_env` (default: `PLEXD_BOOTSTRAP_TOKEN`). |

This variable is not processed by `applyEnvOverrides()`. Instead, the registration subsystem reads it directly using `os.Getenv(config.TokenEnv)`.

## Precedence Order

From highest to lowest priority:

1. **Delivered agent settings**: in `plexd up`, the values the control plane delivers in the state pull's `agent_settings` block for `log_level`, the heartbeat and reconcile intervals, the proxy, the uplink choice, the discovery switch, the STUN servers and the NTP servers, unless `agent_settings.pinned` names the key or `agent_settings.accept` is `false` (see [Agent Settings](agent-settings.md#precedence))
2. **CLI flags** — `--api`, `--mode`, `--log-level` (applied in `loadMergedConfig` before `applyEnvOverrides`), and `--api-proxy`, which `applyAPIEnvOverrides()` applies ahead of `PLEXD_API_PROXY`
3. **`applyEnvOverrides()`** — `PLEXD_BOOTSTRAP_TOKEN_FILE`, `PLEXD_ACTIONS_ENABLED`, `PLEXD_AGENT_SETTINGS_ACCEPT`, etc. It calls `applyAPIEnvOverrides()` for `--api-proxy`, `PLEXD_API_TLS_CA_FILE`, `PLEXD_API_PINNED_KEYS` and the three `PLEXD_API_PROXY` variables. `plexd join` calls that function on its own, after its `--api` override and before validation.
4. **Global env vars** — `PLEXD_CONFIG`, `PLEXD_API`, `PLEXD_MODE` (via `envOrDefault` in flag defaults), and `PLEXD_LOG_LEVEL`, which `loadMergedConfig()` reads for `plexd up` when `--log-level` is empty
5. **YAML config file** — values from `/etc/plexd/config.yaml` on Linux (or the `--config` path; see [Platform defaults](configuration.md#platform-defaults))
6. **`ApplyDefaults()`** — built-in defaults for zero-valued fields

## Examples

**Override the bootstrap token file:**

```bash
PLEXD_BOOTSTRAP_TOKEN_FILE=/run/secrets/plexd-token plexd up
```

**Trust a private CA for the control plane during a join:**

```bash
PLEXD_API_TLS_CA_FILE=/etc/plexd/control-plane-ca.pem plexd join --token-file /etc/plexd/bootstrap-token
```

**Join through an HTTP proxy:**

```bash
PLEXD_API_PROXY=http://proxy.example.com:3128 plexd join --token-file /etc/plexd/bootstrap-token
```

**Disable actions via environment:**

```bash
PLEXD_ACTIONS_ENABLED=false plexd up
```

**Enable HTTP node API on a custom address:**

```bash
PLEXD_NODE_API_HTTP_ENABLED=true PLEXD_NODE_API_HTTP_LISTEN=0.0.0.0:9200 plexd up
```

**Run without a config file on a restricted Pod-network deployment:**

```bash
PLEXD_API=https://api.example.com \
PLEXD_PROJECT_ID=... PLEXD_RESOURCE_HANDLE=... \
PLEXD_POLICY_ENABLED=false \
PLEXD_HEALTH_LISTEN=0.0.0.0:9101 \
plexd up
```

Without `PLEXD_POLICY_ENABLED=false` this pod aborts on the firewall pre-flight, because it holds no `CAP_NET_ADMIN`; without `PLEXD_HEALTH_LISTEN` its liveness probe never reaches the loopback-bound listener. Neither default changes — this run opts out of both explicitly.

**Set the log level and the API URL:**

```bash
PLEXD_LOG_LEVEL=debug PLEXD_API=https://api.example.com plexd up
```

## See Also

- [Configuration Reference](configuration.md) — Full YAML configuration schema
- [CLI Reference](cli.md) — Command-line flags and commands
