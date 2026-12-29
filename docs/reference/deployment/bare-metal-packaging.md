---
title: Bare-Metal Packaging Reference
---

# Bare-Metal Packaging Reference

Reference documentation for the `internal/packaging` module, which installs plexd as a host service and manages it afterwards: a systemd unit on Linux and other Unix, a launchd daemon on macOS, a Windows service under the Service Control Manager (SCM).

## InstallConfig

Configuration struct for packaging and installing plexd.

| Field          | Type   | Default                                  | Description                                  |
|----------------|--------|------------------------------------------|----------------------------------------------|
| `BinaryPath`   | string | `/usr/local/bin/plexd` (Linux)           | Path to install the plexd binary (per platform, below) |
| `ConfigDir`    | string | `/etc/plexd` (Linux)                     | Configuration directory ([per platform](../core/configuration.md#platform-defaults)) |
| `DataDir`      | string | `/var/lib/plexd` (Linux)                 | Data directory ([per platform](../core/configuration.md#platform-defaults)) |
| `RunDir`       | string | `/var/run/plexd` (Linux)                 | Runtime directory ([per platform](../core/configuration.md#platform-defaults)) |
| `LogDir`       | string | *(empty on Linux)*                       | Directory the service manager writes plexd's output to (per platform, below) |
| `UnitFilePath` | string | `/etc/systemd/system/plexd.service` (Linux) | Path of the service definition file (per platform, below) |
| `ServiceName`  | string | `plexd`                                  | Name the host's service manager knows plexd by |
| `APIBaseURL`   | string | *(empty)*                                | Control plane API URL (optional)             |
| `TokenValue`   | string | *(empty)*                                | Bootstrap token value (optional)             |
| `TokenFile`    | string | *(empty)*                                | Path to token file to copy from (optional)   |
| `CAFile`       | string | *(empty)*                                | Path to a PEM CA bundle to copy to `{ConfigDir}/control-plane-ca.pem`, the name `InstalledCAFileName` holds (optional; `--ca-file`) |

Three of those defaults are resolved per platform:

| Field          | Linux                               | macOS                                                  | Windows                        |
|----------------|-------------------------------------|--------------------------------------------------------|--------------------------------|
| `BinaryPath`   | `/usr/local/bin/plexd`              | `/usr/local/bin/plexd`                                  | `%ProgramFiles%\plexd\plexd.exe` |
| `UnitFilePath` | `/etc/systemd/system/plexd.service` | `/Library/LaunchDaemons/com.plexsphere.plexd.plist`     | *(empty)*                      |
| `LogDir`       | *(empty)*                           | `/Library/Logs/plexd`                                   | *(empty)*                      |

`UnitFilePath` is empty on Windows because the SCM keeps its service definition in its own database rather than in a file. `LogDir` is empty wherever the manager keeps the logs itself: journald on Linux, the Application Event Log on Windows. `%ProgramFiles%` is the `ProgramFiles` environment variable, with `C:\Program Files` as the fallback when it is unset or empty.

### Methods

- **`ApplyDefaults()`** — Sets default values for zero-valued fields.
- **`Validate() error`** — Returns an error if any required field (`BinaryPath`, `ConfigDir`, `DataDir`, `RunDir`, `ServiceName`) is empty. `UnitFilePath` and `LogDir` are not required, because they are legitimately empty on some platforms; the managers that need one check it themselves.

## GenerateUnitFile

```go
func GenerateUnitFile(cfg InstallConfig) string
```

Produces a complete systemd unit file. Calls `cfg.ApplyDefaults()` before generating output.

### Unit file directives

| Section     | Directive                | Value                                    | Purpose                                      |
|-------------|--------------------------|------------------------------------------|----------------------------------------------|
| `[Unit]`    | `Description`            | `plexd node agent`                       | Service description                          |
|             | `After`                  | `network-online.target`                  | Start after network is available             |
|             | `Wants`                  | `network-online.target`                  | Declare network dependency                   |
|             | `Wants`                  | `plexd-session-helper.socket`            | Start the session helper socket with plexd   |
|             | `After`                  | `plexd-session-helper.socket`            | Listen on the helper socket before plexd dials it |
|             | `After`                  | `ntpd.service ntp.service ntpsec.service` | Start after an `ntpd` of the host, which exits when plexd holds UDP port 123 |
|             | `StartLimitBurst`        | `5`                                      | Max restart attempts in interval             |
|             | `StartLimitIntervalSec`  | `60`                                     | Crash loop protection window (seconds)       |
| `[Service]` | `Type`                   | `simple`                                 | Process type                                 |
|             | `ExecStart`              | `{BinaryPath} up --config {ConfigDir}/config.yaml` | Start command                   |
|             | `Restart`                | `always`                                 | Restart unconditionally                      |
|             | `RestartSec`             | `5s`                                     | Delay between restarts                       |
|             | `LimitNOFILE`            | `65536`                                  | File descriptor limit for WireGuard tunnels  |
|             | `EnvironmentFile`        | `-{ConfigDir}/environment`               | Optional environment file (dash = optional)  |
|             | `AmbientCapabilities`    | `CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_BPF` | Network capabilities for WireGuard, ICMP and ports below 1024, those of public ingress and UDP port 123 of the time server, and `CAP_BPF` for the maps of the relay's kernel forwarding |
|             | `CapabilityBoundingSet`  | `CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_BPF` | Limit capabilities to required set   |
|             | `ProtectSystem`          | `full`                                   | Make /usr, /boot, /efi and /etc read-only    |
|             | `ProtectHome`            | `true`                                   | Make /home, /root, /run/user inaccessible    |
|             | `ReadWritePaths`         | `-{DataDir} -{RunDir} -{ConfigDir}/bootstrap-token` | Allow writes to the data and runtime dirs and the bootstrap token file |
| `[Install]` | `WantedBy`               | `multi-user.target`                      | Enable at boot in multi-user mode            |
|             | `Also`                   | `plexd-session-helper.socket`            | Enabling or disabling plexd does the same to the socket |

`systemctl enable --now plexd` therefore enables the helper socket and starts it
with plexd. The sandbox directives stay: the session helper is what runs outside
them.

`CAP_NET_BIND_SERVICE` lets a bridge bind a [public ingress](../bridge/public-ingress.md)
rule's listen port below 1024, such as 443 or 80. Every node needs it to open UDP
port 123 for its [time server](../networking/time-server.md) while the control
plane delivers `ntp_servers`: without it that key reads `failed` with the detail
`could not open 127.0.0.1:123: bind: permission denied`. A unit an earlier release
wrote keeps `CAP_NET_ADMIN CAP_NET_RAW` until `plexd install` writes it again;
until then, a drop-in adds the capability, because systemd merges repeated
capability lines:

```ini
# /etc/systemd/system/plexd.service.d/bind-service.conf
[Service]
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
```

Run `systemctl daemon-reload` and `systemctl restart plexd` after adding it.

`CAP_BPF` lets a bridge whose relay runs on Linux 6.6 or newer create the maps
of the eBPF program that forwards the relayed pairs' transport datagrams in the
kernel, which `CAP_NET_ADMIN` then loads and attaches (see
[Kernel Forwarding](../bridge/nat-relay.md#kernel-forwarding)). A node that is
no relaying bridge never loads the program. A self-upgrade replaces the binary
alone and keeps the unit an earlier release wrote, so such a bridge logs
`relay: kernel forwarding unavailable, forwarding in the process` with an
`error` that contains `operation not permitted`, and relays in the process as
before, until `plexd install` writes the unit again. Until then, a drop-in adds
the capability:

```ini
# /etc/systemd/system/plexd.service.d/bpf.conf
[Service]
AmbientCapabilities=CAP_BPF
CapabilityBoundingSet=CAP_BPF
```

Run `systemctl daemon-reload` and `systemctl restart plexd` after adding it.

`After=ntpd.service ntp.service ntpsec.service` starts plexd after an `ntpd` of
the host. An `ntpd` that finds UDP port 123 taken exits, so it has to start
first, and plexd then reports `ntp_servers` as `failed` and leaves the port to
it. The line orders the starts only: systemd does not wait until `ntpd` holds the
port. systemd ignores the names a host does not have. chrony and OpenNTPD are not
in the line, because either can be a client of plexd: when a client's unit is
ordered after `plexd.service`, the line would close a cycle, and systemd breaks a
cycle by dropping a start job, which can be plexd's own. `time-sync.target` is
not in it either, because it can wait for a client that asks plexd.

A self-upgrade keeps the unit an earlier release wrote, so on such a host plexd
can open the port at the next boot before `ntpd` starts, which then exits. Until
`plexd install` writes the unit again, a drop-in adds the order, because systemd
adds up repeated `After` lines:

```ini
# /etc/systemd/system/plexd.service.d/after-ntpd.conf
[Unit]
After=ntpd.service ntp.service ntpsec.service
```

Run `systemctl daemon-reload` after adding it. The order counts from the next
boot on. A host that keeps its own `ntpd` can pin `ntp_servers` instead, and
plexd then never opens the port (see
[`ntp_servers` reads `failed`](../../guide/troubleshooting.md#ntp-servers-reads-failed)).

`/etc` stays read-only for plexd on purpose. The session helper trusts
`config.yaml` and the signing key it pins at `{ConfigDir}/session-signing-key`
only because plexd cannot write them. The bootstrap token file is the one path
under `ConfigDir` the unit lets plexd write: plexd cannot unlink the spent token,
because its directory stays read-only, so it empties the file instead (see
[Registration](../core/registration.md)). The hooks directory is created by
`plexd install`, not by plexd.

Every `ReadWritePaths` entry carries the `-` prefix, which tells systemd to skip
a path that does not exist instead of failing the unit with `226/NAMESPACE`.
`RunDir` lives on tmpfs and is gone after every reboot until plexd recreates it
for the node API socket, and `plexd deregister --purge` removes `DataDir` until
plexd saves a new identity. `/run` and `/var` stay writable under
`ProtectSystem=full`, so plexd can create both. A token file that does not exist
at start leaves nothing to empty.

## Session helper units

```go
func GenerateSessionHelperSocketUnit() string
func GenerateSessionHelperServiceUnit(cfg InstallConfig) string
```

The session helper starts the processes of mediated ssh sessions, and the screen
agents of [desktop sessions](../desktop/desktop-sessions.md), outside plexd's
sandbox, and keeps their [new desktops](../desktop/desktop-sessions.md#new-desktops)
(see [Session helper](../networking/secure-access-tunneling.md#session-helper)).
The socket unit, `plexd-session-helper.socket`, is root-only, and `Accept=yes`
starts one helper instance per connection:

```ini
[Unit]
Description=plexd session helper socket

[Socket]
ListenStream=/run/plexd-session-helper.sock
SocketMode=0600
SocketUser=root
SocketGroup=root
Accept=yes
MaxConnections=512
TriggerLimitIntervalSec=0

[Install]
WantedBy=sockets.target
```

systemd's defaults for `Accept=yes` sockets would let one session holder break
ssh sessions for the whole node. `MaxConnections=64` is below the 400 processes
plexd's defaults allow (10 sessions of 4 connections of 10 channels), and more
than 200 connections in 2 s would put the socket in a failed state until an
operator restarts it. The unit raises `MaxConnections` above plexd's own bound,
which is what limits the helpers, and turns the trigger limit off. A desktop
session of the current screen holds one connection for as long as its stream
runs, and two while a later attach takes the stream over. A new desktop holds the
instance of its first connection for as long as the desktop lives, also between
attaches: that helper keeps the desktop, and the later attaches reach it on a
socket of its own under `/run/plexd-desktops`, not through this one. Both count
against the same 10 sessions, so 512 still covers every helper plexd may run.

The template each connection instantiates, `plexd-session-helper@.service`, calls
`cfg.ApplyDefaults()` for `{BinaryPath}` and `{ConfigDir}`:

```ini
[Unit]
Description=plexd session helper (one mediated session process)
CollectMode=inactive-or-failed

[Service]
Type=simple
ExecStart={BinaryPath} session-helper --config {ConfigDir}/config.yaml
StandardInput=null
StandardOutput=journal
StandardError=journal
KillMode=control-group
```

It carries no sandbox directives on purpose: it exists to run outside plexd's
sandbox, where a shell can become the login user and a screen agent the screen's
user, and its guard is the helper's own check of the session token against a key
plexd cannot write. `KillMode=control-group` takes down whatever a session left
behind, a screen agent and its children included. A stop of the unit sends
`SIGTERM` to the helper and its screen agents at once; a desktop helper takes
it, and `SIGINT` and `SIGHUP` too, as plexd hanging up, so the agent gets 1.5 s
to release the keys and buttons the viewer holds before the helper kills it.
The agent of a new desktop runs in a unit of its own,
`plexd-desktop-<pid of the helper>.service`, and in the scope of its logind
session, outside the helper's cgroup: the helper that keeps the desktop has
systemd kill both before it exits, and on a stop of its unit it ends the desktop
the same way.
`deploy/systemd/` ships all four units, the [upgrade helper
unit](#upgrade-helper-unit) included, byte-identical to the generators' output
for the Linux defaults, which a unit test keeps true.

### plexd session-helper

A hidden command that serves one request of the helper protocol on fd 3 and
exits 0, or 1 on an error. The request is an ssh process or, on Linux on amd64
and arm64, the screen or the new desktop of a desktop session (see
[Desktop mode](../networking/secure-access-tunneling.md#desktop-mode)). An
instance that keeps a new desktop serves the desktop's later attaches on its own
socket and exits once the desktop ended. It is not run by hand, and runs in one
of two modes:

| Mode | When | Signing key |
|------|------|-------------|
| Socket | `LISTEN_PID` is its pid and `LISTEN_FDS` is `1` (systemd `Accept=yes`), without `--child` | `tunnel.session_signing_public_key` from `--config`, else the key pinned at `session-signing-key` beside the config file, written from `identity.json` on the first run |
| Child | `--child`, when plexd starts it because the socket does not exist | Every `--trusted-key` (standard base64); no config is read and nothing is pinned |

`--trusted-key` in socket mode, `--child` without `--trusted-key`, and a run that
is neither socket-activated nor `--child` (or both) are refused. On macOS only the
child mode exists: a run without `--child` is refused with `plexd session-helper:
plexd starts it as its own child (--child); macOS has no helper socket`. The socket mode
unsets `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES` before it starts anything.
Resolving the key fails on a malformed pin
(`session helper: pinned key <path> is malformed`), on an unregistered node when
no pin exists yet (`session helper: node is not registered; no signing key to
pin`), and on any other error reading the pin
(`session helper: read pinned key <path>`); the helper then answers nothing and
the client's login gets a launch error, and a desktop attach is declined with
`screen_unavailable` and `the session helper could not open the screen`, a
`new_desktop` attach included.

In socket mode the helper also reads `tunnel.enabled`,
`tunnel.desktop_sessions_enabled` and `tunnel.new_desktop_session` from
`--config`, and refuses a desktop request with `turned_off` when either of the
first two is `false`. An instance that keeps a new desktop reads
`tunnel.enabled`, `tunnel.desktop_sessions_enabled` and its trust anchor again
for each later attach, and refuses the attach with `turned_off` when either key
is `false`. It reads `tunnel.new_desktop_session` once, when it starts the
desktop. A child
helper serves desktop requests without reading them, because plexd has checked
them before it starts one. plexd starts no child for a new desktop, because a
child ends with plexd and cannot keep one. The socket-activated helper names its binary for the unit
of a new desktop with `os.Executable`, and declines new desktops, logging
`session helper cannot name its binary, so it declines new desktops`, when that
fails.

### plexd desktop-agent

A hidden command on Linux on amd64 and arm64, the screen agent of a desktop
session. The session helper starts it as `/proc/self/exe desktop-agent`, so the
agent is always the binary the helper runs, even when an upgrade replaced the
file on disk, as the screen's user, or as `desktop-agent --card` under uid and
gid 65534 for the card of a screen plexd cannot read. It reads its setup from
fd 3, a socketpair to the helper, and serves one screen: it asks for approval
when the token requires it, captures and encodes the screen, puts the viewer's
input on it, keeps the clipboard in step and shows the notice. It is not run by
hand.

As `desktop-agent --new-desktop` it is the agent of a
[new desktop](../desktop/desktop-sessions.md#new-desktops): the child of
`/bin/sh`, the main process of the transient unit `plexd-desktop-<pid>.service`,
which the keeper asks systemd for, running as the session's user in a logind
session that PAM's `login` service opens. The shell starts it by the path of
the binary the keeper runs, `/usr/local/bin/plexd` after a default install, and
not through `/proc/self/exe`, so the user must be able to execute that file,
and `/bin/sh`. The agent ends when the shell ends. Its connection
to the keeper is its standard input, and the setup that names the desktop to
start comes there. It starts the desktop, Xvfb and an X session or GNOME Shell,
serves it without notice or question, pauses while no viewer is attached, and
ends the desktop and every process of its cgroup on every way out. It bounds its
own threads to 2, because the unit passes no variable of plexd's own. It logs
to the journal under the identifier `plexd-desktop`, with the output of the
desktop's programs. A desktop kept across an upgrade of plexd keeps the agent
and the keeper of the release it started with; a desktop started after the
upgrade runs the new binary.

A Node that starts new desktops needs systemd and logind, a PAM service `login`
that runs pam_systemd, and Xvfb with an X session, such as the packages `xvfb`
and `xfce4-session` with `xfwm4`, `xfce4-panel` and `xfdesktop4`, or GNOME Shell
with PipeWire and `dbus-user-session` (see
[What a Node needs](../desktop/desktop-sessions.md#what-a-node-needs)).

The agent takes nothing from its command line but `--card` and `--new-desktop`,
which exclude each other (`desktop agent: --card and --new-desktop exclude each other`). The agent of
a screen reads `DBUS_SESSION_BUS_ADDRESS` from its environment, on GNOME also
`XDG_RUNTIME_DIR` to find PipeWire's socket, and, through the Go runtime,
`GOMAXPROCS`. What to open, the X cookie included, comes on fd 3, so that
neither `/proc` nor `ps` shows it. The agent of a new desktop reads the
environment PAM's `login` service gave its unit, `XDG_RUNTIME_DIR`, `PATH`,
`XDG_DATA_DIRS` and `DBUS_SESSION_BUS_ADDRESS` among it, and passes it on to the
desktop; its standard input names the session only. It makes the X cookie
itself and keeps it in an authority file of mode 0600 in `XDG_RUNTIME_DIR`,
which stays behind when the agent is killed before it ended the desktop. It
refuses a setup
that names the card without `--card`, and `--card` with a setup that names a
screen. For a screen it connects to the notification service on that bus; when
it reaches none, it logs `no notification service on the session bus` at Info,
asks in a window of its own on X11, and on GNOME cannot ask and shows only
GNOME's own indicator. The helper half-closing fd 3 stops it, the end of the
keeper's connection stops the agent of a new desktop, which then exits with
status 0 also when the keeper's end reset the connection, and `SIGTERM` and
`SIGINT` stop either; on every way out it releases the keys and buttons the
viewer still holds. It logs text to its standard error, which the helper passes
on to its journal, and which the unit of a new desktop writes to the journal.

## Upgrade helper unit

```go
func GenerateUpgradeHelperServiceUnit(cfg InstallConfig) string
```

The upgrade helper installs a release that
[`service.upgrade`](../actions/remote-actions-hooks.md#service-upgrade) staged.
plexd's unit keeps `/usr` read-only for plexd and every hook it runs, so plexd
cannot replace its own binary under it. `plexd-upgrade-helper.service` calls
`cfg.ApplyDefaults()` for `{BinaryPath}` and `{ConfigDir}`:

```ini
[Unit]
Description=plexd upgrade helper (installs one staged release)
CollectMode=inactive-or-failed

[Service]
Type=oneshot
ExecStart={BinaryPath} upgrade-helper --config {ConfigDir}/config.yaml
TimeoutStartSec=300
StandardInput=null
StandardOutput=journal
StandardError=journal
```

It has no `[Install]` section: nothing enables it, and plexd starts it with
`systemctl start plexd-upgrade-helper.service`, which returns once the helper has
exited. It carries no sandbox directives on purpose: it exists to write the
binary's directory, which plexd's unit keeps read-only. Its guard is the
helper's own verification of the staged release's Sigstore bundle against the
`upgrade` section of the configuration file, which plexd cannot write.
`CollectMode=inactive-or-failed` makes systemd forget a failed run, so the next
upgrade starts the unit again, and `TimeoutStartSec=300` ends a run that hangs.

plexd uses the helper when `systemctl` is on `PATH` and the unit file exists
beside `plexd.service`, which it checks on every `service.upgrade`. Otherwise
`service.upgrade` replaces the binary in place, as before: on a host whose units
a release without the helper wrote, and on macOS and Windows. An upgrade through
the helper needs the binary's size free twice, each at most 512 MiB: on the
data directory's filesystem for the staged copy, and on the binary's for the
helper's temporary copy.

### plexd upgrade-helper

A hidden command that installs the release staged in `<data_dir>/upgrade` and
exits 0, or 1 on an error, which it prints to stderr, and so to the unit's
journal, as `Error: <error>`. It takes no argument and no flag besides
`--config`, and is not run by hand. In order, it:

1. Reads `--config` and builds the Sigstore verifier from its `upgrade` section.
   An error returns `upgrade helper: <error>`.
2. Resolves the binary it runs from and follows its symlinks, failing with
   `upgrade helper: resolve executable path:` or
   `upgrade helper: resolve symlinks:`. The unit starts the installed binary,
   so that is the binary it replaces.
3. Checks the stage without following symlinks: `<data_dir>/upgrade` must be a
   directory, `plexd` a regular file of 1 byte to 512 MiB, and
   `plexd.sigstore.json` a regular file of at most 8 MiB. Each file must still
   be the same file when it is opened.
4. Removes the `.plexd-upgrade-*` files a killed run left beside the binary,
   copies the staged binary into a new temporary file there while it hashes it,
   and syncs the copy.
5. Verifies the bundle against the copy's SHA-256, so the bytes it verified are
   the bytes it installs.
6. Sets mode 0755, renames the copy over the binary, and logs
   `staged release installed` with `path` and `sha256`.

Once the stage directory passed its check, the helper removes both staged files
on every return, and its temporary copy on every error. It does not compare
versions: a signed release older than the running one is installed like any
other. It does not restart plexd; `service.upgrade` does that once
`systemctl start` returned.

The errors of steps 3 to 6 start with `upgrade helper: upgrade: apply:`:

| Error | Cause |
|-------|-------|
| `no staged release in <dir>` | The stage directory or its `plexd` does not exist |
| `no staged bundle in <dir>` | `plexd.sigstore.json` does not exist |
| `stage directory <dir> is not a directory` | The stage path is a file or a symlink; nothing is removed |
| `staged binary is empty` | `plexd` has no bytes |
| `staged binary is not a regular file`, `staged bundle is not a regular file` | A symlink, a directory or a device, or a file replaced between the check and the open |
| `staged binary exceeds <n> bytes`, `staged bundle exceeds <n> bytes` | Over 512 MiB or 8 MiB |
| `create temp file: <error>` | The binary's directory is not writable |
| `staged release refused: <error>` | The bundle does not verify against the copy under `upgrade.signing_issuer` and `upgrade.signing_identity_regexp` |
| `replace binary: <error>` | The rename over the binary failed |

An I/O error of a step names the step instead: `stat staged binary`,
`read staged bundle`, `copy staged binary`, `sync binary`, `close binary` or
`chmod binary`.

## GenerateLaunchdPlist

```go
func GenerateLaunchdPlist(cfg InstallConfig) string
```

Produces the LaunchDaemon property list macOS loads from `/Library/LaunchDaemons`. Calls `cfg.ApplyDefaults()` before generating output, and escapes every interpolated string as XML character data.

### Plist keys

| Key                                | Value                                    | Purpose                                      |
|------------------------------------|------------------------------------------|----------------------------------------------|
| `Label`                            | `com.plexsphere.plexd`                   | The reverse-DNS label launchd keys the daemon by |
| `ProgramArguments`                 | `{BinaryPath}`, `up`, `--config`, `{ConfigDir}/config.yaml` | Start command, one array entry per argument |
| `RunAtLoad`                        | `true`                                   | Start when launchd loads the daemon          |
| `KeepAlive`                        | `true`                                   | Restart unconditionally (the unit file's `Restart=always`) |
| `ThrottleInterval`                 | `5`                                      | Seconds between restarts (`RestartSec=5s`)   |
| `StandardOutPath`                  | `{LogDir}/plexd.log`                     | Where the daemon's stdout goes               |
| `StandardErrorPath`                | `{LogDir}/plexd.log`                     | Where the daemon's stderr goes               |
| `SoftResourceLimits.NumberOfFiles` | `65536`                                  | File descriptor limit (`LimitNOFILE`)        |
| `HardResourceLimits.NumberOfFiles` | `65536`                                  | File descriptor limit (`LimitNOFILE`)        |

launchd has no `StartLimitBurst` counterpart, so a daemon that exits on a configuration error restarts every five seconds until an operator boots it out. It has no `EnvironmentFile` counterpart either: `PLEXD_*` overrides on macOS go into `config.yaml`, or into an `EnvironmentVariables` dict an operator adds by hand.

When the daemon finds its own stderr to be the log file above, it writes its log records through a writer that reopens the path whenever the file sitting there changes, so the newsyslog rotation below does not strand its output in the renamed file. Every reopen uses `O_NOFOLLOW`, because `/Library/Logs` is writable by the admin group and the daemon runs as root. A symlink already at the path is therefore left alone entirely: the writer is not installed and the records keep going to the descriptor launchd opened, rather than to a writer whose every write the reopen would refuse. Output the log handler does not produce (a Go panic trace, and the missing-configuration warning that runs before the logger exists) still goes to that descriptor in either case.

## GenerateNewsyslogConf

```go
func GenerateNewsyslogConf(cfg InstallConfig) string
```

Produces the rotation rule `plexd install` writes to `/etc/newsyslog.d/com.plexsphere.plexd.conf`. launchd appends to `StandardOutPath` forever, so without it the log grows without bound. The rule carries no `path_to_pid_file` for the reason above. That field names the process newsyslog signals after a rotation; without it the signal goes to syslogd rather than to the daemon, and the daemon needs no signal to find the new file.

```
# plexd log rotation, written by plexd install
/Library/Logs/plexd/plexd.log	644	5	10240	*	J
```

The fields are mode `644`, five rotated generations kept, rotation at 10240 KiB (10 MiB), no time restriction, and `J` for bzip2 compression.

## Windows service configuration

The SCM has no definition file. `Register` creates the service with this configuration, or refreshes an existing one through `UpdateConfig`:

| Setting            | Value                                                        |
|--------------------|--------------------------------------------------------------|
| Service name       | `plexd`                                                       |
| `DisplayName`      | `plexd node agent`                                            |
| `Description`      | `Plexsphere node agent. Registers the node, builds WireGuard mesh tunnels and enforces network policy.` |
| `StartType`        | `mgr.StartAutomatic` — starts at boot                         |
| `ErrorControl`     | `mgr.ErrorNormal`                                             |
| `BinaryPathName`   | `"{BinaryPath}" up --config {ConfigDir}\config.yaml`, each argument quoted where it needs it |
| `ServiceStartName` | *(empty)* — the service runs as LocalSystem                   |

Recovery actions are the SCM's counterpart to `Restart=always` and `RestartSec=5s`: three `ServiceRestart` actions five seconds apart, a 60-second reset period, and `SetRecoveryActionsOnNonCrashFailures(true)`. The SCM applies the last action to every later failure, so the service restarts indefinitely.

`Register` also installs the Application Event Log source `plexd`, pointed at `%SystemRoot%\System32\EventCreate.exe`, whose message table renders event ids 1 to 1000 as the message text. plexd ships no message DLL of its own.

## GenerateDefaultConfig

```go
func GenerateDefaultConfig(apiBaseURL, tlsCAFile string) string
```

Produces a minimal default `config.yaml`. When `apiBaseURL` is empty, writes a commented-out placeholder. The two paths it always writes are the platform defaults ([per platform](../core/configuration.md#platform-defaults)); the values below are the Linux ones.

A non-empty `tlsCAFile` adds `tls_ca_file: <tlsCAFile>` to the `api` section. That section is then written uncommented even without a URL, with only `base_url` as the commented placeholder. With `tlsCAFile` empty, the output has no `tls_ca_file` line. The installer passes `{ConfigDir}/control-plane-ca.pem` when `CAFile` is set. The path is a plain YAML scalar, so the space in the macOS path and the backslashes in the Windows path need no quoting.

### Output fields

| Field                      | Value                                  | Description               |
|----------------------------|----------------------------------------|---------------------------|
| `api.base_url`             | Provided URL or `# api: base_url: …`  | Control plane API URL     |
| `api.tls_ca_file`          | `/etc/plexd/control-plane-ca.pem` (Linux), only when `tlsCAFile` is set | CA bundle added to the system roots |
| `data_dir`                 | `/var/lib/plexd` (Linux)               | Data directory            |
| `log_level`                | `info`                                 | Log verbosity             |
| `registration.token_file`  | `/etc/plexd/bootstrap-token` (Linux)   | Bootstrap token file path |

## Installer

```go
func NewInstaller(cfg InstallConfig, mgr ServiceManager, root RootChecker, logger *slog.Logger) *Installer
```

The Installer owns the files that are the same on every platform — the binary, the config, the CA bundle, the token — and leaves the service definition to the `ServiceManager`.

### Install() error

Installs plexd as a host service. Steps:

1. Verify privileges (`RootChecker.IsRoot()`): root on Unix, an elevated token on Windows
2. Verify the host's service manager is available (`ServiceManager.Available()`)
3. Read the CA bundle if `CAFile` is set, and keep each `CERTIFICATE` block that `x509.ParseCertificate` accepts, re-encoded without PEM headers; every other block, a private key included, is dropped. A read failure returns `packaging: read CA file "<path>": …` and a file without a certificate `packaging: no certificate found in CA file "<path>"`, both before anything on the host changes
4. Create directories: `ConfigDir` (0755), `ConfigDir/hooks` (0755), `DataDir` (0700), `RunDir` (0755), and `LogDir` (0755) where it is set. An existing directory and its contents are left as they are
5. Copy the running binary to `BinaryPath` (0755)
6. Write default `config.yaml` if absent (preserves existing). A preserved file is not edited: with `CAFile` set, the installer logs `existing config preserved, api.tls_ca_file not written` at Warn with `path` and `tls_ca_file`
7. If `CAFile` is set, write the certificates read in step 3 to `{ConfigDir}/control-plane-ca.pem` (0644) and log `CA bundle installed` with `src` and `dst`; a failure returns `packaging: write CA file: …`. Because step 3 read the bytes first, `CAFile` may name the installed file itself
8. Write bootstrap token if `TokenValue` or `TokenFile` is set (0600)
9. Register the service (`ServiceManager.Register()`)

The service is registered, never started. `--api-url` is optional, so an install can legitimately precede a usable configuration; the start command per platform is in the [CLI reference](../core/cli.md#plexd-install).

### Uninstall(purge bool) error

Removes the plexd host service. Steps:

1. Verify privileges
2. If the service is not registered (`ServiceManager.Registered()`), return nil (idempotent)
3. Stop the service and remove its definition (`ServiceManager.Unregister()`)
4. Remove binary
5. If `purge` is true, remove `DataDir` and `ConfigDir` recursively

The CA bundle lives in `ConfigDir`, so only `purge` removes it; a plain uninstall keeps it beside the `config.yaml` that names it.

On Windows the binary is a running image whenever `plexd uninstall` runs from the installed path, and Windows refuses to delete one. The file is renamed to `plexd.exe.old` and handed to the boot-time delete queue instead, so it disappears at the next reboot.

## Interfaces

### ServiceManager

```go
type ServiceManager interface {
    Name() string
    Available() bool
    Registered(cfg InstallConfig) (bool, error)
    Register(cfg InstallConfig) error
    Unregister(cfg InstallConfig) error
    Start(cfg InstallConfig) error
    Stop(cfg InstallConfig) error
    Restart(ctx context.Context, cfg InstallConfig) error
    Status(cfg InstallConfig) (ServiceStatus, error)
}
```

`NewServiceManager(logger)` returns the host's own. What each method does per manager:

| Method       | systemd                                     | launchd                                                  | Service Control Manager                              |
|--------------|---------------------------------------------|----------------------------------------------------------|------------------------------------------------------|
| `Name`       | `systemd`                                   | `launchd`                                                 | `service control manager`                            |
| `Available`  | `systemctl` on `PATH`                       | `launchctl` on `PATH`                                     | the SCM accepts a connection                         |
| `Registered` | the unit file exists                        | the plist exists                                          | `OpenService` finds the service                      |
| `Register`   | write `plexd.service`, the two session helper units and the upgrade helper unit beside it, `systemctl daemon-reload` | write the plist and the newsyslog rule | `CreateService` or `UpdateConfig`, recovery actions, Event Log source |
| `Unregister` | `systemctl stop` and `disable` for plexd and `plexd-session-helper.socket`, remove the four unit files, `daemon-reload` | `launchctl bootout`, remove the plist and the newsyslog rule | stop, `Delete`, remove the Event Log source |
| `Start`      | `systemctl start`                           | `launchctl bootstrap system <plist>`                      | `Service.Start`                                      |
| `Stop`       | `systemctl stop`                            | `launchctl bootout` when loaded                           | `Service.Control(svc.Stop)`, then poll for `Stopped` |
| `Restart`    | `systemctl restart`                         | `launchctl kickstart -k`                                  | a detached `Restart-Service`                         |
| `Status`     | `systemctl is-active`                       | `launchctl print` reports `state = running`               | `Service.Query` reports `Running`                    |

`Status` returns `ErrNotRegistered` when the service definition is missing, and otherwise `StatusRunning` or `StatusStopped`.

`Register` never starts the service, on any platform. What "registered" means differs: a systemd unit is written but not enabled; a launchd plist in `/Library/LaunchDaemons` is loaded at the next boot; a Windows service with automatic start starts at the next boot.

`Stop` on launchd boots the daemon out rather than calling `launchctl stop`, because `KeepAlive` would restart a stopped daemon immediately. `Restart` on Windows goes through a detached PowerShell process: the SCM has no restart control, and the caller is usually the service being restarted, so stopping it from inside would kill whatever was meant to start it again.

### SystemdController

```go
type SystemdController interface {
    IsAvailable() bool
    DaemonReload() error
    Enable(service string) error
    Disable(service string) error
    Start(service string) error
    Stop(service string) error
    Restart(ctx context.Context, service string) error
    IsActive(service string) bool
}
```

Production implementation (`NewSystemdController()`) uses `os/exec` to call `systemctl`. The systemd `ServiceManager` drives `systemctl` only through this interface, so its unit-file flow is testable without systemd.

### RootChecker

```go
type RootChecker interface {
    IsRoot() bool
}
```

Production implementation (`NewRootChecker()`) uses `os.Getuid() == 0` on Unix and the process token's elevation state on Windows, where `os.Getuid` returns -1 and would refuse an Administrator along with everybody else.

## File paths and permissions

Linux:

| Path                                      | Permission | Created by | Description              |
|-------------------------------------------|------------|------------|--------------------------|
| `/usr/local/bin/plexd`                    | 0755       | Install    | plexd binary             |
| `/etc/plexd/`                             | 0755       | Install    | Configuration directory  |
| `/etc/plexd/hooks/`                       | 0755       | Install    | Hook scripts; read-only to plexd under its unit |
| `/etc/plexd/config.yaml`                  | 0644       | Install    | Service configuration    |
| `/etc/plexd/bootstrap-token`              | 0600       | Install    | Bootstrap token; emptied rather than removed after registration under the unit |
| `/etc/plexd/control-plane-ca.pem`         | 0644       | Install    | CA bundle from `--ca-file`, certificates only |
| `/etc/plexd/environment`                  | *(user)*   | Operator   | Optional env vars        |
| `/var/lib/plexd/`                         | 0700       | Install    | Data directory           |
| `/var/run/plexd/`                         | 0755       | Install    | Runtime directory        |
| `/etc/systemd/system/plexd.service`       | 0644       | Install    | Systemd unit file        |
| `/etc/systemd/system/plexd-session-helper.socket` | 0644 | Install | Session helper socket unit |
| `/etc/systemd/system/plexd-session-helper@.service` | 0644 | Install | Session helper service template |
| `/etc/systemd/system/plexd-upgrade-helper.service` | 0644 | Install | Upgrade helper unit |
| `/var/lib/plexd/upgrade/`                 | 0700       | plexd      | Holds a staged release only during an upgrade |
| `/run/plexd-session-helper.sock`          | 0600       | systemd    | Session helper socket, root only |
| `/run/plexd-desktops/`                    | 0700       | Session helper | Sockets of the keepers of new desktops, `<id>.sock` with mode 0600, root only |
| `/etc/plexd/session-signing-key`          | 0644       | Session helper | The pinned signing key the tokens of ssh and desktop sessions verify against; written on the helper's first run when `tunnel.session_signing_public_key` is unset |

The daemon's own output goes to journald.

macOS:

| Path                                                | Permission | Created by | Description                    |
|-----------------------------------------------------|------------|------------|--------------------------------|
| `/usr/local/bin/plexd`                              | 0755       | Install    | plexd binary                   |
| `/Library/Application Support/plexd/`               | 0755       | Install    | Configuration directory        |
| `/Library/Application Support/plexd/hooks/`         | 0755       | Install    | Hook scripts                   |
| `/Library/Application Support/plexd/data/`          | 0700       | Install    | Data directory                 |
| `/var/run/plexd/`                                   | 0755       | Install    | Runtime directory              |
| `/Library/LaunchDaemons/com.plexsphere.plexd.plist` | 0644       | Install    | LaunchDaemon definition, `root:wheel` |
| `/Library/Logs/plexd/`                              | 0755       | Install    | Log directory                  |
| `/Library/Logs/plexd/plexd.log`                     | *(launchd)*| launchd    | Daemon stdout and stderr       |
| `/etc/newsyslog.d/com.plexsphere.plexd.conf`        | 0644       | Install    | Log rotation rule              |

launchd refuses to load a daemon whose plist is not owned by `root:wheel` and writable only by its owner, which is what the installer's own privileges produce.

Windows:

| Path                                    | Created by | Description                                        |
|-----------------------------------------|------------|----------------------------------------------------|
| `%ProgramFiles%\plexd\plexd.exe`         | Install    | plexd binary                                       |
| `%ProgramFiles%\plexd\plexd.exe.old`     | Upgrade    | The previous binary, removed by the next upgrade or at the next reboot after `plexd uninstall` |
| `%ProgramData%\plexd\`                   | Install    | Configuration directory                            |
| `%ProgramData%\plexd\hooks\`             | Install    | Hook scripts                                       |
| `%ProgramData%\plexd\data\`              | Install    | Data directory                                     |
| `%ProgramData%\plexd\run\`               | Install    | Runtime directory                                  |
| SCM service `plexd`                     | Install    | Service definition, in the SCM's own database      |
| Event Log source `plexd`                | Install    | The Application log the daemon writes to           |

Windows has no POSIX permission bits; access is governed by the ACLs those directories inherit.

## Token validation

Bootstrap tokens are validated with the same rules as `internal/registration/token.go`:

- Maximum length: 512 bytes
- Characters: printable ASCII only (0x20–0x7E)
- Token priority: `TokenValue` > `TokenFile`
- Written to `{ConfigDir}/bootstrap-token` with 0600 permissions

## Install script

The install script (`deploy/install.sh`) is a POSIX-compatible shell script. It installs plexd on Linux and macOS. Windows has no install script, because a POSIX script cannot serve it; that install is the manual walkthrough in the [Windows installation guide](../../how-to/windows-installation.md).

### Usage

```sh
curl -fsSL https://get.plexsphere.com/install.sh | sh -s -- [OPTIONS]
```

### Flags

| Flag              | Description                                | Default    |
|-------------------|--------------------------------------------|------------|
| `--token VALUE`   | Bootstrap token for enrollment             | *(none)*   |
| `--api-url URL`   | Control plane API URL                      | *(none)*   |
| `--version VERSION` | Version to install                       | `latest`   |
| `--no-start`      | Don't start the service after install      | *(start)*  |

The script passes no CA bundle to `plexd install`: it has no `--ca-file`, and an unknown option is fatal. A host whose control plane is behind a private CA runs `plexd install --ca-file` itself.

### Behavior

1. Detects the OS: Linux or macOS (`Darwin`); anything else is fatal
2. Detects architecture (`x86_64` → `amd64`, `aarch64` and `arm64` → `arm64`; Linux reports `aarch64` where macOS reports `arm64` for the same silicon)
3. Downloads `plexd-{os}-{arch}` from the artifact URL
4. Downloads and verifies SHA-256 checksum
5. Creates the `plexd` and `plexd-secrets` groups where `groupadd` exists
6. Runs `plexd install` with passthrough flags
7. Starts the service unless `--no-start`: `systemctl enable --now plexd` on Linux, `launchctl bootstrap system /Library/LaunchDaemons/com.plexsphere.plexd.plist` on macOS
8. Cleans up temporary files on exit

Step 5 is a no-op on macOS, which has no `groupadd`: the script warns and carries on, and the node API socket stays owner-only. Create the two groups with `dscl` to widen it, as the [local node API guide](../../how-to/local-node-api.md#prerequisites) shows.

### Environment variables

| Variable              | Description                       | Default                                      |
|-----------------------|-----------------------------------|----------------------------------------------|
| `PLEXD_ARTIFACT_URL`  | Base URL for binary artifacts     | `https://artifacts.plexsphere.com/plexd`      |
