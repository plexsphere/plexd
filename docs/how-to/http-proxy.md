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

There are three places to set the proxy. The flag takes precedence over the
variable, and the variable over the file.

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
after a change. Note the time first, because the journal also holds the lines of
earlier starts:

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

## What does not use this proxy

These settings apply only to plexd's connections to its control plane and to
the upload URLs the control plane hands out. These connections do not use them:

- **The upgrade download, a bridge's ACME client and the local endpoint
  reporters** follow `HTTPS_PROXY` and `NO_PROXY` from plexd's environment.
- **STUN and WireGuard** use UDP, which an HTTP proxy does not carry. See
  [Network Requirements](../guide/security.md#network-requirements).

With a proxy set, plexd never connects to the control plane directly, not even
when the proxy is down. No setting exempts a host from the proxy. A node that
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
- [Security](../guide/security.md#threat-model): what a proxy on the path can see
  and do
