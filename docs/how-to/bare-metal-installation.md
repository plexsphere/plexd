---
title: Bare-Metal Installation Guide
---

# Bare-Metal Installation Guide

Step-by-step guide for installing plexd on a bare-metal Linux server.

## Prerequisites

- **Linux** server (amd64 or arm64)
- **Root access** (sudo or root user)
- **Network connectivity** to the control plane API
- **Bootstrap token** from the control plane (for enrollment)

## Quick start

Install plexd with a single command:

```sh
curl -fsSL https://get.plexsphere.com/install.sh | sh -s -- \
  --token <YOUR_BOOTSTRAP_TOKEN> \
  --api-url https://api.plexsphere.com
```

This downloads the binary, verifies its checksum, installs plexd as a systemd service, and starts it.

### Install script flags

| Flag              | Description                                |
|-------------------|--------------------------------------------|
| `--token VALUE`   | Bootstrap token for enrollment             |
| `--api-url URL`   | Control plane API URL                      |
| `--version VERSION` | Version to install (default: `latest`)  |
| `--no-start`      | Don't start the service after install      |

The script has no `--ca-file`. For a control plane behind a private CA, install by hand and pass the CA bundle to `plexd install --ca-file`, as in [step 2](#_2-install-as-a-systemd-service) below.

## Manual installation

### 1. Download the binary

```sh
# For amd64
curl -fsSL -o /tmp/plexd https://artifacts.plexsphere.com/plexd/latest/plexd-linux-amd64

# For arm64
curl -fsSL -o /tmp/plexd https://artifacts.plexsphere.com/plexd/latest/plexd-linux-arm64

chmod +x /tmp/plexd
```

### 2. Install as a systemd service

```sh
sudo /tmp/plexd install --token <YOUR_BOOTSTRAP_TOKEN>
```

For a control plane behind a private CA, pass the CA bundle as well:

```sh
sudo /tmp/plexd install --token <YOUR_BOOTSTRAP_TOKEN> \
  --api-url https://api.example.com --ca-file ./corp-ca.pem
```

The install copies the bundle's certificates to `/etc/plexd/control-plane-ca.pem`, where the service can read it, and names that file as `api.tls_ca_file` in a newly generated `config.yaml`. See [CA bundle](../reference/core/configuration.md#ca-bundle).

This creates:

| Path                                 | Description              |
|--------------------------------------|--------------------------|
| `/usr/local/bin/plexd`               | plexd binary             |
| `/etc/plexd/config.yaml`            | Service configuration    |
| `/etc/plexd/bootstrap-token`        | Bootstrap token (0600)   |
| `/etc/plexd/control-plane-ca.pem`   | CA bundle (0644), with `--ca-file` only |
| `/etc/plexd/hooks/`                  | Hook scripts directory   |
| `/var/lib/plexd/`                    | Data directory           |
| `/var/run/plexd/`                    | Runtime directory        |
| `/etc/systemd/system/plexd.service` | Systemd unit file        |

### 3. Enable and start the service

```sh
sudo systemctl enable --now plexd
```

## Automated installation

For automated provisioning with configuration management tools (Ansible, Puppet) or PXE boot:

### 1. Pre-provision the token file

Write the bootstrap token to `/etc/plexd/bootstrap-token` before running the installer:

```sh
mkdir -p /etc/plexd
echo -n "<TOKEN>" > /etc/plexd/bootstrap-token
chmod 600 /etc/plexd/bootstrap-token
```

### 2. Run the install script without --token

```sh
curl -fsSL https://get.plexsphere.com/install.sh | sh -s -- \
  --api-url https://api.plexsphere.com
```

plexd reads the pre-provisioned token file on startup and registers automatically.

### 3. Environment-based token

Alternatively, set the token via the systemd environment file:

```sh
mkdir -p /etc/plexd
echo "PLEXD_BOOTSTRAP_TOKEN=<TOKEN>" > /etc/plexd/environment
```

Token resolution order: direct value > file > environment variable > metadata service.

## Control plane key pins

When the operator has configured control plane key pins, the join command the control plane gives you writes them into `/etc/plexd/environment`, as the line `PLEXD_API_PINNED_KEYS=<pins joined by ,>` after `PLEXD_API=`. The shipped systemd unit reads that file, so plexd then accepts the control plane's TLS session only when its chain carries a pinned key, from registration on, and logs `control plane key pins loaded` with their `count` at start. The install script above writes no pins. See [Control plane key pins](../reference/core/configuration.md#control-plane-key-pins).

A change of the pins on the control plane reaches only the nodes enrolled after it. To change the pins of an enrolled node, edit the line in `/etc/plexd/environment` and restart plexd:

```sh
sudoedit /etc/plexd/environment   # PLEXD_API_PINNED_KEYS=<pin>,<pin>
sudo systemctl restart plexd
```

Removing the line removes the pins. Before the control plane's certificate chain moves to a key no pin names, for example to another CA, add a pin of the new key on every node that has pins, or the node refuses the control plane once the chain moves. A command that writes the file with `>`, as in step 3 above, replaces the line; on a node with pins, add to the file with `>>` instead.

## Verification

### Check service status

```sh
sudo systemctl status plexd
```

Expected output:

```
● plexd.service - plexd node agent
     Loaded: loaded (/etc/systemd/system/plexd.service; enabled; preset: enabled)
     Active: active (running) since ...
```

### Check plexd status

```sh
plexd status
```

### View logs

```sh
# Follow logs in real-time
journalctl -u plexd -f

# View recent logs
journalctl -u plexd --since "5 minutes ago"
```

## Uninstall

### Preserve configuration and data

```sh
sudo plexd uninstall
```

This stops and disables the service, removes the binary and unit file, but keeps `/etc/plexd/` and `/var/lib/plexd/`.

### Purge everything

```sh
sudo plexd uninstall --purge
```

This removes all files including configuration and data directories.

## Troubleshooting

### Service fails to start

Check the journal for errors:

```sh
journalctl -u plexd -n 50 --no-pager
```

Common issues:

- **Missing token**: Provide a bootstrap token via `plexd join` or the `--token` flag.
- **Network unreachable**: Verify connectivity to the control plane API URL.
- **Permission denied**: Ensure plexd was installed as root.

### `failed to delete token file` or `hook watcher stopped` in the journal

A host installed before plexd's unit granted write access to the token file, and before `plexd install` created the hooks directory, logs these on its first start. Its unit also fails with `status=226/NAMESPACE` after a reboot. Re-run the installer, which rewrites the unit and creates `/etc/plexd/hooks/` while keeping `config.yaml`, then restart the service:

```sh
sudo plexd install
sudo systemctl restart plexd
```

A node that logged `failed to delete token file` has already registered, and plexd runs token cleanup only while it registers, so the token is still on disk. It may still be valid under its BootstrapToken policy, because a reusable token admits further redemptions. Remove it once, from outside the unit's sandbox:

```sh
sudo rm -f /etc/plexd/bootstrap-token
```

### Verify the unit file

```sh
systemctl cat plexd
```

### Restart the service

```sh
sudo systemctl restart plexd
```

## See also

- [Bare-Metal Packaging Reference](../reference/deployment/bare-metal-packaging.md) — Full reference for InstallConfig, unit file directives, and install script flags.
