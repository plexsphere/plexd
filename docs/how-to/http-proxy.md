---
title: Reaching the Control Plane through an HTTP Proxy
---

# Reaching the Control Plane through an HTTP Proxy

At a site that lets traffic out only through an HTTP proxy, plexd has to know
the proxy before it can register. This guide shows how to set the proxy for
`plexd join` and for the service, with credentials and with a TLS proxy.

plexd opens each connection to the control plane as a CONNECT tunnel through
the proxy. It verifies the control plane's certificate inside the tunnel, so
the proxy forwards ciphertext. For every rule and error, see
[HTTP proxy](../reference/core/configuration.md#http-proxy) in the
configuration reference.

## What the proxy must allow

1. **A CONNECT to the control plane.** Allow the host and port of
   `api.base_url`, which has to be an `https` URL. Without a port in the URL,
   the port is 443. The proxy resolves this host name, so the node does not
   have to.
2. **A CONNECT to the upload hosts.** The control plane answers an action whose
   output is too large for its callback with an upload URL, which can name
   another host. Ask whoever runs the control plane for these hosts. If the
   proxy refuses them, only the uploads fail.
3. **Tunnels that stay open.** The event stream holds one tunnel for as long as
   plexd runs, and each open terminal holds one. If the proxy closes the event
   stream's tunnel, plexd opens the stream again. If it closes a terminal's
   tunnel, that terminal is disconnected. A proxy that limits how long a tunnel
   may live or stay idle needs an exception for these hosts.
4. **No TLS inspection.** A proxy that inspects TLS puts a certificate of its
   own in place of the control plane's. plexd refuses that certificate unless
   the node trusts the CA that signed it, and many sites add that CA to the
   system roots of their hosts. plexd then accepts the certificate without an
   error, and the proxy can read and change every request, the node's
   credential included. Exempt the hosts above from inspection, whether plexd
   reports an error or not, and do not add the CA of an inspecting proxy to
   `api.tls_ca_file`. A node with control plane key pins refuses such a proxy
   even when its CA is trusted, because no pin names the keys of the chain the
   proxy presents.

A proxy that asks for credentials has to accept Basic authentication.

`tls_insecure_skip_verify: true` cannot be used with a proxy: plexd stops at
start with `api: config: tls_insecure_skip_verify cannot be used with
proxy_url`, because a proxy in front of a node that verifies nothing could
read and change every request. For a control plane behind a private CA, name
that CA in `api.tls_ca_file`.

Control plane key pins (`api.pinned_keys` or `PLEXD_API_PINNED_KEYS`) work
through the proxy: plexd checks them on the control plane's TLS session inside
the tunnel, as on a direct connection. See
[Control plane key pins](../reference/core/configuration.md#control-plane-key-pins).

## Set the proxy

There are three places on the host to set the proxy. The flag takes precedence
over the variable, and the variable over the file. A proxy the control plane
delivers takes precedence over all three in the running service (see
[A proxy from the control plane](#a-proxy-from-the-control-plane)).

### In the configuration file

Add the proxy to the `api` section of the configuration file, which is
`/etc/plexd/config.yaml` on Linux (see
[Platform defaults](../reference/core/configuration.md#platform-defaults)):

```yaml
api:
  base_url: https://api.example.com
  proxy_url: http://proxy.example.com:3128
```

`plexd up` and `plexd join` both read this file. Keep a password out of it:
`plexd install` writes it with mode 0644, so every local user can read it.

### In the environment file of the systemd unit

The unit reads `/etc/plexd/environment` at each start. Append to the file,
because it can already hold other settings:

```bash
echo 'PLEXD_API_PROXY=http://proxy.example.com:3128' | sudo tee -a /etc/plexd/environment
```

If the file did not exist, this command usually creates it readable by every
local user. Keep a password out of this file as well, and use the password file
below. If the file has to hold a password, run
`sudo chmod 600 /etc/plexd/environment` before you add it.

Only the systemd unit reads this file. For a `plexd join` that you run by hand,
and for the services on other platforms, use the configuration file. A single
`plexd join` can also take the flag.

### With the flag

```bash
sudo plexd join --api-proxy http://proxy.example.com:3128 --token-file /etc/plexd/bootstrap-token
```

The flag applies to this one command. The service needs the proxy as well, so
also set it in one of the two files above. Do not put a password in the flag:
every local user can read a command's flags in the process list.

## Add credentials

Put the user name in the URL and the password in a file that only root can
read. If `/etc/plexd/proxy-password` already exists, remove it first, because a
file that exists keeps its mode:

```bash
sudo rm -f /etc/plexd/proxy-password
```

The next command creates the file with mode 0600, owned by root. It reads the
password from the terminal, so the password does not end up in the shell
history. Type the password, press Enter, and then press Ctrl-D:

```bash
sudo sh -c 'umask 077 && cat > /etc/plexd/proxy-password'
```

Then name the file beside the URL:

```yaml
api:
  base_url: https://api.example.com
  proxy_url: http://node@proxy.example.com:3128
  proxy_password_file: /etc/plexd/proxy-password
```

In the environment file, the same settings are:

```bash
PLEXD_API_PROXY=http://node@proxy.example.com:3128
PLEXD_API_PROXY_PASSWORD_FILE=/etc/plexd/proxy-password
```

plexd drops the line end after the password and uses the rest as it is.
Characters that are reserved in URLs need no escaping in this file. In the URL,
percent-encode them in the user name, for example `%40` for `@`.

With an `http` proxy URL, plexd sends the credentials to the proxy unencrypted.
Use an `https` proxy where the network between the node and the proxy is not
trusted.

## Use a TLS proxy

With an `https` proxy URL, plexd connects to the proxy over TLS and always
verifies its certificate. If a private CA signed that certificate, name the CA
in `proxy_ca_file`:

```yaml
api:
  base_url: https://api.example.com
  proxy_url: https://node@proxy.example.com:3129
  proxy_password_file: /etc/plexd/proxy-password
  proxy_ca_file: /etc/plexd/proxy-ca.pem
```

`PLEXD_API_PROXY_CA_FILE` sets the same path in the environment.

`proxy_ca_file` is for the proxy only, and `tls_ca_file` is for the control
plane only. If the same private CA signed both certificates, set both keys to
the same file. The control plane key pins do not apply to the proxy's
certificate either.

## Restart and verify

plexd reads the settings and both files when it starts, so restart the service
after a change. A proxy the control plane delivers needs no restart. Note the
time first, because the journal also holds the lines of earlier starts:

```bash
since=$(date '+%Y-%m-%d %H:%M:%S')
sudo systemctl restart plexd
sudo journalctl -u plexd --no-pager --since "$since" | grep -E 'through an HTTP proxy|HTTPS_PROXY is set'
```

These commands are for a Linux host with systemd. Elsewhere, restart the service
and read its log with the host's own tools. Look only at lines from after the
restart.

With a proxy, the new process logs one line that names it, with the password
replaced:

```
level=INFO msg="control plane reached through an HTTP proxy" proxy=https://node:xxxxx@proxy.example.com:3129 proxy_ca_file=/etc/plexd/proxy-ca.pem
```

The running service logs the first line again whenever its proxy changes, for
example when a proxy from the control plane takes the place of this one.

A line that starts with `HTTPS_PROXY is set but the control plane client does
not read it` means that plexd has no proxy setting. Both lines are logged at
Info. With `log_level` set to `warn` or `error`, plexd logs neither, so a missing
line shows nothing. At `info` or `debug`, a process that has started without the
first line uses no proxy.

plexd logs the first line before it connects, so the line does not show that the
proxy works. Three things do:

- A node that is not registered yet logs `registration successful` once it has
  reached the control plane.
- For a registered node, wait a minute, and check on the control plane that a
  heartbeat arrived after the restart. plexd sends one every 30 seconds by
  default. On the node, look for failures since the restart:

  ```bash
  sudo journalctl -u plexd --no-pager --since "$since" | grep -E 'heartbeat: send failed|transient error, backing off'
  ```

  The errors in these lines say what failed. See
  [Agent fails to register](../guide/troubleshooting.md#agent-fails-to-register)
  for the errors of the proxy.
- From the first release after v0.44.0, each heartbeat also reports the path
  to the control plane. Once a heartbeat sent after the restart has arrived,
  the Node read shows `control_plane_path` as `{"kind":"proxy"}`, and
  `plexctl node get <node-id>` prints `proxy` under `CONTROL_PLANE_PATH`. The
  heartbeat names no proxy: it carries none of its URL, host and
  credentials.

`plexd status` does not answer this question. Its `delivery_mode` reads
`streaming` from the start, and stays that way for the first 5 minutes in which
the event stream cannot connect.

## A proxy from the control plane

An operator can set a proxy for a node on the control plane, on its Domain, its
Project or the node itself. The control plane delivers it in the
`agent_settings` block of the node's state pull, and `plexd up` uses it in place
of the proxy of the file, the variable and the flag, without a restart. This
moves a node at a remote site to another proxy without a login on the host.

The delivered proxy is an `http` or `https` URL that may name a user, with an
optional CA bundle for an `https` proxy. The control plane never puts the
password into the pull. It names the password by an id, and plexd fetches it
sealed under the node's secret key, keeps the opened password in memory, and
stores only the sealed envelope in `agent-settings.json` in the data directory,
with mode 0600. The password never appears in the configuration file, in the
environment or in a log line. The CA bundle verifies the proxy only, never the
control plane, as `proxy_ca_file` does.

A wrong proxy can cut a node off, so plexd runs a delivered proxy on trial:

1. It switches to the new proxy and logs `agent settings path change on trial`.
   Then it asks for a state pull at once, and again every 10 seconds while the
   trial runs.
2. The first pull that succeeds confirms the change, and plexd logs
   `agent settings path change confirmed`.
3. When no pull succeeds within `agent_settings.trial_timeout`, 2 minutes by
   default, plexd returns to the proxy or the direct connection that worked
   before, logs Warn `agent settings path change rolled back`, and reports the
   key as `rolled_back` to the control plane. When a pull succeeds within one
   more `trial_timeout`, the rollback is final: plexd does not try that proxy
   again while the control plane keeps delivering it.
4. When no pull succeeds within that second `trial_timeout` either, the
   rollback proved nothing: the control plane is out of reach on both paths.
   plexd logs `agent settings rollback proved nothing, the delivered value is
   tried again` and tries the delivered proxy at the next pull.

Any pull that succeeds confirms the change, on whatever path it came. A node
that also reaches the control plane through an uplink Node can therefore keep a
proxy that does not work, and the heartbeat's `control_plane_path` then names
the uplink Node.

When the control plane stops delivering a proxy, plexd returns to the proxy of
the file, the variable or the flag, or to the direct connection, on trial as
well.

A switch to a delivered proxy logs lines like these, the last one at the next
pull:

```
level=INFO msg="control plane reached through an HTTP proxy" proxy=https://ops:xxxxx@proxy.example.com:3128
level=INFO msg="agent settings path change on trial" component=agentsettings keys=[proxy] timeout=2m0s
level=INFO msg="delivered agent setting applied" component=agentsettings key=proxy
level=INFO msg="agent settings path change confirmed" component=agentsettings keys=[proxy]
```

A delivered proxy that plexd cannot use, such as a SOCKS URL, a URL with a
password, or any proxy on a node with `tls_insecure_skip_verify`, logs Warn
`delivered agent setting invalid` with the reason as `detail`. A password plexd
cannot fetch logs Warn `delivered agent setting not applied`. In both cases the
node keeps the proxy it uses. See
[Agent settings are not applied](../guide/troubleshooting.md#agent-settings-are-not-applied).

To keep this host on its own proxy whatever the control plane delivers, pin the
key in the configuration file:

```yaml
agent_settings:
  pinned: [proxy]
```

`PLEXD_AGENT_SETTINGS_PINNED=proxy` in the environment file does the same. To
refuse every setting the control plane delivers, set `accept: false` in the
same section, or `PLEXD_AGENT_SETTINGS_ACCEPT=false`. Restart the service after
either change. plexd then reports the key as `pinned`, or every delivered key as
`refused`, and the operator sees that on the control plane. See
[Agent Settings](../reference/core/agent-settings.md) for the other keys and the
report.

## What does not use this proxy

These settings apply only to plexd's connections to its control plane and to
the upload URLs the control plane hands out. These connections do not use them:

- **The upgrade download, a bridge's ACME client and the local endpoint
  reporters** follow `HTTPS_PROXY` and `NO_PROXY` from plexd's environment.
- **STUN and WireGuard** use UDP, which an HTTP proxy does not carry. See
  [Network Requirements](../guide/security.md#network-requirements).
- **The queries to the NTP servers** the control plane delivers go over UDP port
  123 straight to each server, past the proxy and past the uplink Nodes. At a
  site that lets no UDP out, name servers inside the site, or a node the control
  plane marks as a time server, which the others reach over the mesh. See
  [Time Server](../reference/networking/time-server.md).
- **The stream of a desktop session** runs over UDP between the node and the
  viewer. Only its negotiation goes to the control plane, through the proxy, on a
  connection plexd closes 5 s after the stream is up. See
  [Ports and traffic](../reference/desktop/desktop-sessions.md#ports-and-traffic).

With a proxy set, plexd never connects to the control plane directly, not even
when the proxy is down. A proxy the control plane delivers takes the place of
the local one, and a rollback or a pull without a delivered proxy returns to the
local one. No setting exempts a host from the proxy. A node that
also knows [uplink Nodes](../reference/networking/uplink-node.md#reaching-the-control-plane-through-uplink-nodes),
from `api.uplinks` or from the pull, moves to them when the proxy fails, and
returns to the proxy within about a minute after it works again: the proxy is
the node's first path, and the uplink Nodes rank after it.

## Reference

- [HTTP proxy](../reference/core/configuration.md#http-proxy): the three keys,
  the validation errors, and what is redacted
- [Environment Variables](../reference/core/environment-variables.md#plexd-up-variables):
  the three variables
- [Control Plane Client](../reference/core/control-plane-client.md#http-proxy):
  how the client uses the proxy, and its error types
- [Agent Settings](../reference/core/agent-settings.md): the proxy the control
  plane delivers, its trial and rollback, and the pin
- [Security](../guide/security.md#threat-model): what a proxy on the path can see
  and do
