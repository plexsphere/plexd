---
title: Windows Installation Guide
---

# Windows Installation Guide

Step-by-step guide for installing plexd on Windows, where it runs as a service under the Service Control Manager.

There is no install script for Windows: `deploy/install.sh` is a POSIX shell script and cannot serve it. Every step below is run by hand from an elevated PowerShell.

## Prerequisites

- **Windows on x64 or ARM64.** CI runs the test suite on Windows Server 2025 x64; the ARM64 binary is cross-compiled and not exercised there.
- **An elevated PowerShell.** Start it with "Run as administrator". Creating a Wintun adapter, programming routes and installing filters all need Administrator; the installed service runs as LocalSystem, which satisfies the same requirement.
- **Network connectivity** to the control plane API.
- **A bootstrap token** from the control plane.

No driver download is needed. plexd carries the signed `wintun.dll` inside the binary, one architecture per build, and writes it next to `plexd.exe` before it creates the first adapter.

## Installation

### 1. Download and verify the binary

```powershell
Invoke-WebRequest -Uri https://artifacts.plexsphere.com/plexd/latest/plexd-windows-amd64.exe -OutFile plexd.exe
Invoke-WebRequest -Uri https://artifacts.plexsphere.com/plexd/latest/checksums.sha256 -OutFile checksums.sha256
```

On ARM64, fetch `plexd-windows-arm64.exe` instead.

```powershell
$expected = (Select-String -Path checksums.sha256 -Pattern 'plexd-windows-amd64\.exe$').Line.Split()[0]
$actual   = (Get-FileHash .\plexd.exe -Algorithm SHA256).Hash
if ($actual -ieq $expected) { "checksum ok" } else { "CHECKSUM MISMATCH" }
```

The comparison is case-insensitive because `Get-FileHash` prints uppercase hex and the checksum file holds lowercase.

Every release binary also carries a Sigstore bundle. Verifying it needs `cosign` and proves the binary came out of this repository's release workflow:

```powershell
Invoke-WebRequest -Uri https://artifacts.plexsphere.com/plexd/latest/plexd-windows-amd64.exe.sigstore.json -OutFile plexd.exe.sigstore.json

cosign verify-blob --bundle plexd.exe.sigstore.json `
  --certificate-identity-regexp '^https://github\.com/plexsphere/plexd/\.github/workflows/release\.yml@refs/tags/v.+$' `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com `
  .\plexd.exe
```

Those two values are the defaults `upgrade.signing_identity_regexp` and `upgrade.signing_issuer` carry, which is what plexd itself checks before an in-place upgrade.

### 2. Install the service

```powershell
.\plexd.exe install --token <YOUR_BOOTSTRAP_TOKEN> --api-url https://api.plexsphere.com
```

For a control plane behind a private CA, pass the CA bundle as well:

```powershell
.\plexd.exe install --token <YOUR_BOOTSTRAP_TOKEN> --api-url https://api.example.com --ca-file .\corp-ca.pem
```

The install copies the bundle's certificates to `%ProgramData%\plexd\control-plane-ca.pem`, which inherits the ACL of the configuration directory, and names that file as `api.tls_ca_file` in a newly generated `config.yaml`. plexd trusts it in addition to the system roots; the Windows certificate store stays as it is. See [CA bundle](../reference/core/configuration.md#ca-bundle).

Control plane key pins go in `api.pinned_keys` of `config.yaml`: the service reads no environment file, so `PLEXD_API_PINNED_KEYS` does not reach it. Restart the service after you change them. See [Control plane key pins](../reference/core/configuration.md#control-plane-key-pins).

This creates:

| Path or object                     | Description                                        |
|------------------------------------|----------------------------------------------------|
| `%ProgramFiles%\plexd\plexd.exe`    | plexd binary                                       |
| `%ProgramData%\plexd\`              | Configuration directory                            |
| `%ProgramData%\plexd\config.yaml`   | Service configuration                              |
| `%ProgramData%\plexd\bootstrap-token` | Bootstrap token                                  |
| `%ProgramData%\plexd\control-plane-ca.pem` | CA bundle, with `--ca-file` only            |
| `%ProgramData%\plexd\hooks\`          | Hook scripts directory                             |
| `%ProgramData%\plexd\data\`         | Data directory                                     |
| `%ProgramData%\plexd\run\`          | Runtime directory                                  |
| SCM service `plexd`                | Service definition, automatic start, LocalSystem   |
| Event Log source `plexd`           | The Application log the daemon writes to           |

The binary is copied to `%ProgramFiles%\plexd\plexd.exe`, so the download can be deleted afterwards. The service is registered with automatic start but is not started by the install.

### 3. Start the service

```powershell
sc.exe start plexd
```

`Start-Service plexd` does the same thing.

### 4. Allow inbound WireGuard traffic

```powershell
New-NetFirewallRule -DisplayName 'plexd WireGuard' -Direction Inbound `
  -Protocol UDP -LocalPort 51820 -Action Allow
```

51820 is the `wireguard.listen_port` default; use the port your configuration sets. plexd's own WFP permits are soft, which means they cannot open a port Windows Defender Firewall closes, so this rule has to be added separately.

A node behind NAT that only ever initiates handshakes reaches its peers without the rule. A node other peers must reach directly needs it.

A bridge needs the same rule for the `listen_port` of each `wireguard` user access provider and each `wireguard` site-to-site tunnel its state pull delivers: a device starts its handshake to the provider's port, and a remote site that starts one does so to the tunnel's port. `-LocalPort` takes a list:

```powershell
New-NetFirewallRule -DisplayName 'plexd bridge WireGuard' -Direction Inbound `
  -Protocol UDP -LocalPort 51821,51830 -Action Allow
```

51821 and 51830 stand for the ports the state pull delivers; each provider's and each tunnel's entry in the node API's [`status.user-access`](../reference/core/nodeapi.md#status-user-access) and [`status.site-to-site`](../reference/core/nodeapi.md#status-site-to-site) reports carries its `listen_port`. See [User Access Integration](../reference/bridge/user-access-integration.md#windows) and [Site-to-Site VPN](../reference/bridge/site-to-site-vpn.md#routes-and-policy).

Every node also needs a rule for plexd's [round-trip probe](../reference/networking/wireguard.md#round-trip-probe). plexd answers its peers' probes on UDP port 7911 of its mesh address, inside the tunnel. Its WFP permit for that port is soft too and cannot open the port where Windows Defender Firewall closes it:

```powershell
New-NetFirewallRule -DisplayName 'plexd round-trip probe' -Direction Inbound `
  -Protocol UDP -LocalPort 7911 -Action Allow
```

A node without the rule still measures its peers, because the answer to its own probe comes back on the flow the probe opened, but it answers no peer's probe, so its peers report no round-trip time for it.

A node the control plane marks as a [time server](../reference/networking/time-server.md) needs a rule for UDP port 123. The mark itself opens nothing:

```powershell
New-NetFirewallRule -DisplayName 'plexd time server' -Direction Inbound `
  -Protocol UDP -LocalPort 123 -Action Allow
```

On Windows plexd gives out time only while the Windows Time service is disabled (see [`ntp_servers` reads `failed`, naming W32Time](#ntp-servers-reads-failed-naming-w32time)).

## Automated installation

Pre-provision the token before installing, then leave `--token` off:

```powershell
New-Item -ItemType Directory -Force -Path "$env:ProgramData\plexd" | Out-Null
Set-Content -Path "$env:ProgramData\plexd\bootstrap-token" -Value '<TOKEN>' -NoNewline
```

The service runs as LocalSystem and does not read an interactive user's environment, so `PLEXD_*` overrides set in a shell do not reach it. Put those settings in `config.yaml`.

## Verification

### Check the service

```powershell
Get-Service plexd
```

Expect `Status` to read `Running`. `sc.exe query plexd` reports the same thing.

### Check plexd

```powershell
plexd status
```

Run it from the elevated shell. The node API is a named pipe whose security descriptor admits LocalSystem and Administrators only, so a non-elevated shell is refused: an unelevated token carries the Administrators SID as deny-only.

### View logs

```powershell
plexd logs
```

That renders the 100 most recent Application-log records written under provider `plexd`, oldest first. The same query by hand:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='plexd'} -MaxEvents 50
```

Event Viewer shows them under Windows Logs, Application, source `plexd`. `plexd logs --follow` is refused on Windows: the Event Log's live feed is a subscription with no command-line form.

A `plexd up` started by hand in a console logs to stderr rather than to the Event Log, so only what the service wrote appears there.

## Uninstall

```powershell
plexd uninstall
```

This stops the service, whose stop removes plexd's mesh DNS rules from the Name Resolution Policy Table and clears the mesh adapter's search list, deletes it from the SCM, removes the Event Log source, and keeps `%ProgramData%\plexd\`.

```powershell
plexd uninstall --purge
```

This removes the configuration and data directories as well.

Windows refuses to delete a running image, and `plexd uninstall` usually runs from the installed path. The binary is renamed to `plexd.exe.old` and handed to the boot-time delete queue, so it disappears at the next reboot.

## Troubleshooting

### `wireguard setup failed, continuing without WireGuard`

The log carries `Access is denied. (creating a Wintun adapter requires Administrator)`. plexd was started from a shell that is not elevated, so no adapter was created and the agent is running without a mesh. The service runs as LocalSystem and is unaffected.

### `wintun.dll is missing beside plexd.exe`

plexd writes the embedded driver next to its own binary before creating the first adapter. This means the file was removed afterwards, or the directory is not writable by the account the service runs under. Reinstalling puts it back.

### plexd exits before it registers, naming Administrator

```
policy enforcement needs Administrator
```

plexd checks that it can enforce policy *before* it spends a redemption of its bootstrap token. Run it elevated or as the LocalSystem service. To run the node without enforcement instead, set `policy.enabled: false` in `config.yaml`.

### The service restarts every five seconds

The SCM's recovery actions retry three times five seconds apart and then apply the last action to every later failure, so a service that exits on a configuration error restarts indefinitely. Inspect the actions with `sc.exe qfailure plexd`, and read the Event Log for the reason.

### `service.reload_config` fails

Windows has no signal that maps to a configuration reload, so the action returns `reload signal not supported on windows; restart the service instead`. Restart it:

```powershell
Restart-Service plexd
```

### `wg show` reports no device

`wgctrl` and `wg.exe` reach a WireGuard device only through a LocalSystem-owned UAPI pipe. A plexd started from a console owns its own pipe, so those tools find nothing; against the service, which is how plexd normally runs, `wg show plexd0` works.

### A mesh name does not resolve

plexd answers the mesh names on `127.0.0.1`, port 53, and registers its resolver as rules of the Name Resolution Policy Table, from which the DNS Client takes the server for the names under each rule. Check which rules the DNS Client applies, and how a name resolves:

```powershell
Get-DnsClientNrptPolicy
Resolve-DnsName <name>
Resolve-DnsName -Server 127.0.0.1 <name>
```

`Get-DnsClientNrptPolicy` should list the mesh domains, each with a leading dot and the name server `127.0.0.1`, and with a catch-all also `.local` and `.`. It lists none of them when plexd registered nothing. `Resolve-DnsName <name>` resolves through the DNS Client as other programs do, and with `-Server 127.0.0.1` asks plexd directly. `nslookup` asks the adapter's DNS server itself and bypasses the table, so a name it does not resolve says nothing about plexd.

The log line `mesh dns registered with Dnscache` shows a registration. `mesh dns listener cannot bind, mesh names are not answered` means another program holds port 53 on `127.0.0.1`, `mesh dns not registered, Dnscache is not usable` means `dns.listen_port` is not 53, and `mesh dns registration failed` carries the error of the registry or of the search list. plexd removes its rules and the search list when it stops. After a crash or a kill the rules stay until the next start of plexd removes them or a reboot clears them. See [Registration on Windows](../reference/networking/mesh-dns.md#registration-on-windows) and [A mesh name does not resolve](../guide/troubleshooting.md#a-mesh-name-does-not-resolve).

### `ntp_servers` reads `failed`, naming W32Time

```
could not open 127.0.0.1:123: the Windows Time service (W32Time) is not disabled,
and it cannot share UDP port 123 with plexd
```

The control plane delivers NTP servers, and plexd neither asks them nor answers a time query. The Windows Time service needs UDP port 123 for its own queries, so plexd opens the port only while the service is disabled or absent, and it never stops the service or changes its settings. Choose which of the two the host takes its time from.

To take it from plexd, disable the service and run another NTP client against `127.0.0.1`. The client must not open UDP port 123 itself, so an `ntpd` cannot be that client:

```powershell
Set-Service W32Time -StartupType Disabled
Stop-Service W32Time
```

plexd looks at the start type every 30 seconds and opens the port without a restart. Then ask it for the time:

```powershell
w32tm /stripchart /computer:127.0.0.1 /samples:1
```

`w32tm` prints the offset between the host's clock and plexd's time. Nothing sets the clock until the other client runs. When the start type changes back, plexd closes the port at its next look, and `ntp_servers` reads `failed` again.

To keep the service, point it at a Node on another machine that the control plane marks as a time server:

```powershell
w32tm /config /manualpeerlist:"10.100.0.7,0x8" /syncfromflags:manual /update
w32tm /resync
```

`10.100.0.7` stands for the address of the marked Node. A Policy has to let this node reach it on UDP port 123 when it is a mesh address. The flag `0x8` makes the service send client queries, the only ones plexd answers. `ntp_servers` still reads `failed` on this node. To have it read `pinned` instead, pin the key in `config.yaml` and restart plexd:

```yaml
agent_settings:
  pinned: [ntp_servers]
```

A node that keeps the service cannot serve as a time server itself. See [plexd gives out no time](../guide/troubleshooting.md#plexd-gives-out-no-time).

## See also

- [Platform Support](../guide/platform-support.md) — what Windows supports, feature by feature
- [Bare-Metal Packaging Reference](../reference/deployment/bare-metal-packaging.md) — the SCM configuration, recovery actions and the full path table
- [CLI Reference](../reference/core/cli.md) — every command and its flags
- [Using the Local Node API](./local-node-api.md) — reaching the named pipe from a client
