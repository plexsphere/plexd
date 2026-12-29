package packaging

import (
	"fmt"
	"path"
)

// The units of the session helper, which starts the processes of mediated ssh
// sessions and opens the screen of desktop sessions outside plexd's sandbox.
// Their files live beside plexd.service.
const (
	SessionHelperSocketUnitName  = "plexd-session-helper.socket"
	SessionHelperServiceUnitName = "plexd-session-helper@.service"
)

// UpgradeHelperServiceUnitName is the unit that installs a release
// service.upgrade staged, from outside plexd's sandbox. Its file lives beside
// plexd.service.
const UpgradeHelperServiceUnitName = "plexd-upgrade-helper.service"

// sessionHelperSocketPath is where the helper socket listens. It is
// tunnel.DefaultSessionHelperSocket, which plexd dials; a test pins that the two
// agree, since packaging does not import tunnel.
const sessionHelperSocketPath = "/run/plexd-session-helper.sock"

// GenerateUnitFile produces a complete systemd unit file for the plexd service.
// It calls cfg.ApplyDefaults() to fill in zero-valued fields before generating the output.
//
// The unit wants the session helper socket and is ordered after it, and
// enabling plexd enables the socket too (Also=), so `systemctl enable --now
// plexd` brings both up.
//
// The unit is also ordered after ntpd, by the three names its unit can have: an
// ntpd that starts while plexd holds 127.0.0.1:123 exits, so a host's own has
// to start first. systemd ignores the names the host does not have.
//
// DECISION: chrony, OpenNTPD and time-sync.target are left out of that line.
// The first two can be clients of plexd's time server, and time-sync.target can
// wait for such a client. When a client is itself ordered after plexd.service,
// systemd breaks the cycle by dropping a start job, which can be plexd's.
//
// ProtectSystem=full keeps /etc read-only, and the session helper relies on
// that: plexd must not write config.yaml or the signing key the helper pins
// beside it. The bootstrap token file is therefore the only writable path
// under ConfigDir, so the registrar can empty the spent token it cannot
// unlink. Every ReadWritePaths entry is optional ("-"), because a missing one
// fails the unit with 226/NAMESPACE: RunDir is on tmpfs and gone after a
// reboot until plexd recreates it for the node API socket, DataDir is gone
// after deregister --purge until plexd saves a new identity, and an absent
// token file leaves nothing to empty.
func GenerateUnitFile(cfg InstallConfig) string {
	cfg.ApplyDefaults()

	// path, not filepath: a systemd unit is a Linux artifact, so its paths are
	// slash-separated whatever host generates the file.
	configPath := path.Join(cfg.ConfigDir, "config.yaml")
	envPath := path.Join(cfg.ConfigDir, "environment")
	tokenPath := path.Join(cfg.ConfigDir, "bootstrap-token")

	return fmt.Sprintf(`[Unit]
Description=plexd node agent
After=network-online.target
Wants=network-online.target
Wants=plexd-session-helper.socket
After=plexd-session-helper.socket
After=ntpd.service ntp.service ntpsec.service
StartLimitBurst=5
StartLimitIntervalSec=60

[Service]
Type=simple
ExecStart=%s up --config %s
Restart=always
RestartSec=5s
LimitNOFILE=65536
EnvironmentFile=-%s
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_BPF
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_BPF
ProtectSystem=full
ProtectHome=true
ReadWritePaths=-%s -%s -%s

[Install]
WantedBy=multi-user.target
Also=plexd-session-helper.socket
`, cfg.BinaryPath, configPath, envPath, cfg.DataDir, cfg.RunDir, tokenPath)
}

// GenerateSessionHelperSocketUnit produces plexd-session-helper.socket. It is
// root-only (0600), and Accept=yes starts one helper instance per connection.
//
// systemd's defaults for Accept=yes would let one session holder break ssh
// sessions for the whole node: MaxConnections=64 is below the 400 processes
// plexd's defaults allow (10 sessions of 4 connections of 10 channels), and
// going past the trigger limit of 200 per 2 s fails the socket until an
// operator restarts it. MaxConnections is therefore raised above plexd's own
// bound, which is what limits the helpers, and the trigger limit is turned off.
// A desktop session of the current screen holds one connection for as long as
// its stream runs, and two while a later attach takes the stream over. A new
// desktop holds the instance of its first connection for as long as the desktop
// lives, also between attaches: that helper keeps the desktop, and the later
// attaches reach it on a socket of its own, not through this one. Both count
// against the same 10 sessions, so 512 still covers every helper plexd may run.
func GenerateSessionHelperSocketUnit() string {
	return fmt.Sprintf(`[Unit]
Description=plexd session helper socket

[Socket]
ListenStream=%s
SocketMode=0600
SocketUser=root
SocketGroup=root
Accept=yes
MaxConnections=512
TriggerLimitIntervalSec=0

[Install]
WantedBy=sockets.target
`, sessionHelperSocketPath)
}

// GenerateSessionHelperServiceUnit produces plexd-session-helper@.service, the
// template each connection to the socket instantiates. It calls
// cfg.ApplyDefaults() to fill in zero-valued fields.
//
// The unit deliberately carries no sandbox directives: it exists to run
// outside plexd's sandbox, where a shell can become the login user and the
// screen agent the user of the screen. Its guard is the helper's own check of
// the session token against a key plexd cannot write. KillMode=control-group
// takes down whatever a session left behind; a desktop helper waits for its
// screen agents before it exits, so it leaves nothing for it in the normal
// case. The agent of a new desktop runs in a unit of its own,
// plexd-desktop-<helper pid>.service, outside the helper's cgroup: the helper
// that keeps the desktop kills that unit before it exits.
func GenerateSessionHelperServiceUnit(cfg InstallConfig) string {
	cfg.ApplyDefaults()
	return fmt.Sprintf(`[Unit]
Description=plexd session helper (one mediated session process)
CollectMode=inactive-or-failed

[Service]
Type=simple
ExecStart=%s session-helper --config %s
StandardInput=null
StandardOutput=journal
StandardError=journal
KillMode=control-group
`, cfg.BinaryPath, path.Join(cfg.ConfigDir, "config.yaml"))
}

// GenerateUpgradeHelperServiceUnit produces plexd-upgrade-helper.service, the
// oneshot unit plexd starts to install a release it staged in its data
// directory. It calls cfg.ApplyDefaults() to fill in zero-valued fields.
//
// The unit carries no sandbox directives on purpose: it replaces the binary in
// a directory plexd's unit keeps read-only. Its guard is the helper's own
// Sigstore check of the staged binary against the configuration file, which
// plexd cannot write either. The unit has no [Install] section, since plexd
// starts it on demand. Type=oneshot makes systemctl start return with the
// helper's result, TimeoutStartSec bounds a helper that hangs (a oneshot has
// no start timeout by default), and CollectMode=inactive-or-failed unloads a
// failed run so a refused stage does not leave the host degraded.
func GenerateUpgradeHelperServiceUnit(cfg InstallConfig) string {
	cfg.ApplyDefaults()
	return fmt.Sprintf(`[Unit]
Description=plexd upgrade helper (installs one staged release)
CollectMode=inactive-or-failed

[Service]
Type=oneshot
ExecStart=%s upgrade-helper --config %s
TimeoutStartSec=300
StandardInput=null
StandardOutput=journal
StandardError=journal
`, cfg.BinaryPath, path.Join(cfg.ConfigDir, "config.yaml"))
}
