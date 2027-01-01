---
title: Getting Started with Development
package: cmd/plexd
feature: PXD-0026
---

# Getting Started with Development

## Prerequisites

- Go 1.27.5+
- WireGuard tools (`wg`, `wg-quick`) and nftables, for the Linux data plane and the e2e suites
- Docker (for integration tests)

The tree builds and its tests run on Linux, macOS and Windows; only the Linux data plane needs the two host packages above.

## Make Targets

```bash
make build        # Build binary
make test         # Run unit tests
make test-e2e     # Run integration tests (requires Docker)
make test-e2e-desktop  # Run the desktop E2E suite (requires Docker)
make lint         # Run linter
make bpf          # Rebuild the relay's eBPF object (requires Docker)
```

Run `make bpf` only after a change to `internal/bridge/relaybpf/relay.bpf.c`, and commit the rebuilt `relay_bpfel.o` with it. The target compiles the program in Docker with a pinned toolchain, so `go build` and the other targets need no clang; the CI job `bpf` fails when the committed object differs from a rebuild (see [CI Workflow](./ci-workflow.md#bpf)).

## Project Structure

```
plexd/
├── cmd/                    # CLI entrypoints
│   └── plexd/
├── internal/
│   ├── actions/            # Remote actions, hook execution, file watcher
│   ├── agent/              # Core agent lifecycle and heartbeat
│   ├── api/                # Control plane API client, SSE, event verification
│   ├── auditfwd/           # Audit log collection and forwarding (auditd, K8s)
│   ├── bridge/             # Bridge mode: user access, public ingress, site-to-site, relay
│   ├── desktop/            # Desktop sessions: WebRTC stream, screen agent, X11, GNOME, PipeWire
│   ├── fsutil/             # Atomic file operations
│   ├── integrity/          # Binary and file integrity verification
│   ├── kubernetes/         # K8s detection, CRD controller, PlexdHook types
│   ├── logfwd/             # Log collection and forwarding (journald, launchd log file, Event Log, file sources)
│   ├── metrics/            # Metrics collection, system stats, tunnel stats
│   ├── nat/                # STUN-based NAT traversal and endpoint discovery
│   ├── nodeapi/            # Local Node API server, state cache, report sync
│   ├── packaging/          # Host service installer: systemd unit, launchd plist, Windows service
│   ├── paths/              # Per-platform default config, data and runtime dirs
│   ├── peerexchange/       # Peer endpoint exchange protocol
│   ├── policy/             # Network policy evaluation, nftables firewall rules
│   ├── reconcile/          # Configuration reconciliation loop
│   ├── registration/       # Token handling, enrollment, Ed25519 key management
│   ├── tunnel/             # SSH server, secure access tunneling, K8s API proxy, session helper
│   └── wireguard/          # WireGuard interface management via netlink
├── deploy/
│   ├── cloud-init/         # Cloud-init templates and Terraform examples
│   ├── install.sh          # Bare-metal installer script
│   ├── kubernetes/         # DaemonSet manifests, RBAC
│   │   └── crds/           # Custom Resource Definitions (PlexdHook, PlexdNodeState)
│   └── systemd/            # Unit files
├── docs/
│   ├── how-to/             # Task-oriented guides
│   └── reference/          # API and configuration reference
├── Makefile
└── README.md
```

## Platform-specific files

Code that only builds on some operating systems lives in its own file, tagged by the platform it serves. Two conventions are in use:

| Tag | File suffix | Used for | Examples |
|---|---|---|---|
| `//go:build linux` / `//go:build darwin` / `//go:build windows` / `//go:build !linux && !darwin && !windows` | `_linux.go` / `_darwin.go` / `_windows.go` / `_other.go` | Controllers with a per-OS implementation, paired with a stub on the platforms that have none yet | `cmd/plexd/cmd/up_linux.go`, `cmd/plexd/cmd/up_darwin.go`, `cmd/plexd/cmd/up_windows.go`, `cmd/plexd/cmd/up_other.go`, `internal/wireguard/controller_linux.go`, `internal/wireguard/controller_darwin.go`, `internal/wireguard/controller_windows.go`, `internal/bridge/route_linux.go`, `internal/bridge/route_darwin.go`, `internal/bridge/route_windows.go`, `internal/policy/nftables_linux.go`, `internal/policy/pf_darwin.go`, `internal/policy/wfp_windows.go`, `internal/nodeapi/peercred_linux.go`, `internal/nodeapi/peercred_darwin.go`, `internal/nodeapi/peercred_windows.go`, `internal/nodeapi/peercred_other.go` |
| `//go:build unix` / `//go:build windows` | `_unix.go` / `_windows.go` | Syscall helpers that Linux and macOS share | `internal/actions/builtins_unix.go`, `internal/actions/builtins_windows.go`, `internal/packaging/root_unix.go`, `internal/packaging/root_windows.go`, `cmd/plexd/cmd/service_unix.go`, `cmd/plexd/cmd/service_windows.go`, `internal/wireguard/uapi_unix.go`, `internal/wireguard/uapi_windows.go`, `internal/nodeapi/listen_unix.go`, `internal/nodeapi/listen_windows.go`, `internal/nodeapi/peercred_unix.go` |
| `//go:build unix && !darwin` / `//go:build darwin` / `//go:build windows` | `_unix.go` / `_darwin.go` / `_windows.go` | Values every Unix but macOS shares, with macOS and Windows each answering for itself | `internal/paths/paths_unix.go`, `internal/paths/paths_darwin.go`, `internal/paths/paths_windows.go`, `internal/packaging/defaults_unix.go`, `internal/packaging/defaults_darwin.go`, `internal/packaging/defaults_windows.go`, `cmd/plexd/cmd/logs_unix.go`, `cmd/plexd/cmd/logs_darwin.go`, `cmd/plexd/cmd/logs_windows.go` |

Pick `unix` / `windows` when Linux and macOS want the same implementation; `!linux` would wrongly catch Windows. When macOS needs its own answer, narrow the Unix file to `unix && !darwin` and put a `_darwin.go` beside it rather than renaming it to `_linux.go`: that name carries an implicit `linux` constraint and would leave every other Unix, freebsd included, with no definition at all. Every such file carries an explicit `//go:build` line, even when its name already implies the constraint: only `_windows.go`, `_linux.go` and `_darwin.go` are implicit to the Go tool, and `_unix.go` and `_other.go` are not.

Before pushing, check that the tree still builds for every supported target:

```bash
for t in linux/amd64 linux/arm64 linux/mipsle darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  GOOS=${t%/*} GOARCH=${t#*/} CGO_ENABLED=0 go build ./... || exit 1
done

for t in linux/amd64 linux/arm64 linux/mipsle darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  GOOS=${t%/*} GOARCH=${t#*/} CGO_ENABLED=0 go vet ./... || exit 1
done
```

`go vet` compiles the test files too, so it catches a platform-tagged test that no longer builds.

CI covers the same ground: the [Build workflow](./release-workflow.md) compiles all seven targets on every pull request, and the [CI workflow](./ci-workflow.md) runs `go test -race ./...` on Linux, Windows and macOS. The loop above is a faster local check, not the only one. A change under `docs/` is built by the [Docs workflow](./docs-workflow.md) on every pull request, which is also the dead-link check.

## Tests that cannot run everywhere

Most tests run on all three platforms. A test that cannot is constrained, never deleted or excluded from `./...`, and the constraint says what the platform lacks:

| Situation | What to write |
|---|---|
| Every test in the file needs hook scripts | Tag the file `//go:build unix` and name it `_unix_test.go` (`internal/actions/watcher_unix_test.go`) |
| One test needs a hook script | `requireHookScripts(t)`, which skips on Windows |
| One test asserts POSIX permission bits, or forces a failure with `os.Chmod` | Skip on `runtime.GOOS == "windows"` |
| A test checks a mode alongside other things | Wrap only the mode assertion in `if runtime.GOOS != "windows"`, so the rest still runs |
| A test binds the local API endpoint | `shortSocketPath(t)`, which returns a `\\.\pipe\plexd-test-*` name on Windows, then `nodeapi.ListenLocal` and `nodeapi.DialLocal` |
| The test would install or register a real service on a privileged runner | Skip when `packaging.NewRootChecker().IsRoot()` is true (`cmd/plexd/cmd/install_test.go`) |
| The test creates a real utun, which needs root | Skip unless `os.Geteuid() == 0` (`internal/wireguard/controller_darwin_test.go`, `TestDarwinController_RealUTUN`). CI runs it in its own privileged step on the macOS runner; locally, `sudo go test -run TestDarwinController_RealUTUN ./internal/wireguard/` |
| The test creates a real Wintun adapter, which needs the driver and Administrator | Skip unless `PLEXD_TEST_REAL_WINTUN=1` and the process token is elevated (`internal/wireguard/controller_windows_test.go`, `TestWindowsController_RealWintun`). The variable is the gate because the Windows runner is already elevated; CI runs it in its own step there, and locally it is `$env:PLEXD_TEST_REAL_WINTUN='1'; go test -run TestWindowsController_RealWintun ./internal/wireguard/` from an elevated shell |
| The test alters the routing table and the forwarding sysctl, which needs root | Skip unless `os.Geteuid() == 0` (`internal/bridge/route_darwin_test.go`, `TestDarwinRouteController_Real`). CI runs it in the privileged macOS step; locally, `sudo go test -run TestDarwinRouteController_Real ./internal/bridge/` |
| The test alters the routing table and an adapter's forwarding flag, which needs Administrator | Skip unless `PLEXD_TEST_REAL_ROUTES=1` and the process token is elevated (`internal/bridge/route_windows_test.go`, `TestWindowsRouteController_Real`). CI runs it in its own step; locally it is `$env:PLEXD_TEST_REAL_ROUTES='1'; go test -run TestWindowsRouteController_Real ./internal/bridge/` from an elevated shell |
| The test sets a WireGuard manager up on a real utun and routes a peer's routed subnet over it, which needs root | Skip unless `os.Geteuid() == 0` (`internal/bridge/wg_controller_darwin_test.go`, `TestPeerRoutes_RealUTUN`). CI runs it in the privileged macOS step and fails the step unless it passed; locally, `sudo go test -run TestPeerRoutes_RealUTUN ./internal/bridge/` |
| The test sets a WireGuard manager up on a real Wintun adapter and routes a peer's routed subnet over it, which needs the driver and Administrator | Skip unless `PLEXD_TEST_REAL_WINTUN=1`, `PLEXD_TEST_REAL_ROUTES=1` and the process token is elevated (`internal/bridge/wg_controller_windows_test.go`, `TestPeerRoutes_RealWintun`). CI runs it in the Wintun step, which sets both variables and fails unless it passed; locally it is `$env:PLEXD_TEST_REAL_WINTUN='1'; $env:PLEXD_TEST_REAL_ROUTES='1'; go test -run TestPeerRoutes_RealWintun ./internal/bridge/` from an elevated shell |
| The test loads plexd's nftables tables and sends traffic through links or a TUN device of its own under their rules, which needs root | Skip unless `PLEXD_TEST_REAL_NFTABLES=1` and `os.Geteuid() == 0` (`internal/policy/nftables_real_linux_test.go`, `TestNftablesController_Real` and `TestNftablesController_RealDeviceRules`; `tuntraffic_linux_test.go`, `TestNftablesController_RealTraffic` and `TestNftablesController_RealConnLog`); the tables, the links and the NFLOG group live in the test's own network namespaces, so the host's are left alone. CI runs them in the privileged Linux step and fails the step unless all four passed; locally `sudo PLEXD_TEST_REAL_NFTABLES=1 go test -run '^TestNftablesController_Real(Traffic\|ConnLog\|DeviceRules)?$' ./internal/policy/` |
| The test creates a network namespace with an xfrm interface, a persistent tun device and WireGuard interfaces, which needs root | Skip unless `PLEXD_TEST_REAL_LINKS=1` and `os.Geteuid() == 0` (`internal/bridge/vpn_controller_linux_test.go`, `TestNetlinkVPNController_RealLinks`); the links live in the test's own namespace, so the host's are left alone. CI runs it in the privileged Linux step and fails the step unless it passed; locally `sudo PLEXD_TEST_REAL_LINKS=1 go test -run TestNetlinkVPNController_RealLinks ./internal/bridge/` |
| The test adds and removes a route through a dummy link in a network namespace, which needs root | Skip unless `PLEXD_TEST_REAL_LINKS=1` and `os.Geteuid() == 0` (`internal/bridge/route_linux_test.go`, `TestNetlinkRouteController_RealRoutes`); the route and the link live in the test's own namespace. CI runs it in the privileged Linux step and fails the step unless it passed; locally `sudo PLEXD_TEST_REAL_LINKS=1 go test -run TestNetlinkRouteController_RealRoutes ./internal/bridge/` |
| The test builds three network namespaces joined by veth links (`nettest.NewMeshLAN`) and runs a tcp session listener in one of them, which needs root | Skip unless `PLEXD_TEST_REAL_LINKS=1` and `os.Geteuid() == 0` (`internal/tunnel/session_real_linux_test.go`, `TestSession_RealAcceptsOnlyMeshAndLocal`); the links live in the test's own namespaces. CI runs it in the privileged Linux step and fails the step unless it passed; locally `sudo PLEXD_TEST_REAL_LINKS=1 go test -run TestSession_RealAcceptsOnlyMeshAndLocal ./internal/tunnel/` |
| The test builds three network namespaces joined by veth links (`nettest.NewMeshLAN`), runs the mesh DNS server in one of them, writes that namespace's `rp_filter`, `accept_local` and `route_localnet` sysctls and sends raw datagrams, which needs root | Skip unless `PLEXD_TEST_REAL_LINKS=1` and `os.Geteuid() == 0` (`internal/meshdns/server_real_linux_test.go`, `TestServer_RealAnswersNoOtherNetwork`); the links and the sysctls it writes live in the test's own namespaces. CI runs it in the privileged Linux step and fails the step unless it passed; locally `sudo PLEXD_TEST_REAL_LINKS=1 go test -run TestServer_RealAnswersNoOtherNetwork ./internal/meshdns/` |
| The test builds three network namespaces joined by veth links, two nodes with kernel WireGuard links and a relay between them, and loads and attaches the relay's eBPF program there, which needs root | Skip unless `PLEXD_TEST_REAL_LINKS=1` and `os.Geteuid() == 0` (`internal/bridge/relay_kernel_real_linux_test.go`, `TestRelayKernel_Real`); the links, the program's attachments and the sysctls it writes live in the test's own namespaces. CI runs it in the privileged Linux step and fails the step unless it passed; locally `sudo PLEXD_TEST_REAL_LINKS=1 go test -run TestRelayKernel_Real ./internal/bridge/` on Linux 6.6 or newer |
| The test builds three network namespaces joined by veth pairs, writes nftables tables and a legacy iptables table in the middle one and runs `iptables-legacy` there, which needs root | Skip unless `PLEXD_TEST_REAL_LINKS=1` and `os.Geteuid() == 0` (`internal/hostfw/guard_real_linux_test.go`, `TestGuard_Real`); the links and tables live in the test's own namespaces. Its legacy subtest fails, rather than skips, when `iptables-legacy` is missing under the gate. CI runs it in the privileged Linux step and fails the step unless it passed; locally `sudo PLEXD_TEST_REAL_LINKS=1 go test -run '^TestGuard_Real$' ./internal/hostfw/` with the `iptables` package installed (see [Host Firewall Guard](../networking/host-firewall.md#tests)) |
| The test wants loading the relay's eBPF program to fail for lack of privileges, which root has | Skip when `os.Geteuid() == 0` (`internal/bridge/relaybpf/relaybpf_linux_test.go`, `TestLoad_Unprivileged`), because root may load the program. It runs in the ordinary step on the Linux runner, and the privileged Linux step does not select it |
| The test creates a mesh utun and a utun for another network and switches `net.inet.ip.forwarding` on until it ends, which needs root; the tcp session test uses `10.255.241.0/24` and `10.255.242.0/24`, the probe test `10.255.239.0/24` and `10.255.240.0/24` | Skip unless `PLEXD_TEST_REAL_LINKS=1` and `os.Geteuid() == 0` (`internal/tunnel/session_real_darwin_test.go`, `TestSession_RealUTUN`; `internal/wireguard/rtt_real_darwin_test.go`, `TestRTTProbe_RealUTUN`). CI runs both in the second command of the privileged macOS step, with `-p 1`, and fails the step unless both passed; locally `sudo PLEXD_TEST_REAL_LINKS=1 go test -p 1 -run '^(TestSession_RealUTUN\|TestRTTProbe_RealUTUN)$' ./internal/tunnel/ ./internal/wireguard/` |
| The test loads a pf anchor and takes a pf enable reference, which needs root; the traffic test and the connection logging test also create a utun at `10.255.247.1`, and the mesh source rewrite test and the device rule test create utuns in `10.255.244.0/24`, `10.255.245.0/24` and `10.255.246.0/24` and switch `net.inet.ip.forwarding` on until they end | Skip unless `PLEXD_TEST_REAL_PF=1` and `os.Geteuid() == 0` (`internal/policy/pf_darwin_test.go`, `TestPFController_Real`; `tuntraffic_darwin_test.go`, `TestPFController_RealTraffic` and `TestPFController_RealConnLog`; `meshrewrite_darwin_test.go`, `TestPFController_RealMeshSourceRewrite` and `TestPFController_RealDeviceRules`); CI runs them in the privileged macOS step; locally `sudo PLEXD_TEST_REAL_PF=1 go test -run '^TestPFController_Real(Traffic\|ConnLog\|MeshSourceRewrite\|DeviceRules)?$' ./internal/policy/` |
| The test creates a utun at `10.255.249.1/30`, writes configd's dynamic store and resolves through mDNSResponder, which needs root and changes the host's resolver configuration | Skip unless `os.Geteuid() == 0` and `PLEXD_TEST_REAL_RESOLVER=1` (`internal/meshdns/scutil_darwin_test.go`, `TestScutilRegistrar_Real`); CI runs it in the privileged macOS step; locally `sudo PLEXD_TEST_REAL_RESOLVER=1 go test -run TestScutilRegistrar_Real ./internal/meshdns/` |
| The test programs the filter engine and creates a NetNat object, which needs Administrator; the traffic test also creates the Wintun adapter `plexd-fwtest` and injects unsolicited packets, which the Windows Firewall blocks on its own | Skip unless `PLEXD_TEST_REAL_WFP=1` and the token is elevated (`internal/policy/wfp_windows_test.go`, `TestWFPController_Real`; `netnat_windows_test.go`, `TestWFPController_RealNAT`; `tuntraffic_windows_test.go`, `TestWFPController_RealTraffic`); CI runs them in their own step, after `Set-NetFirewallProfile -All -Enabled False`; locally `$env:PLEXD_TEST_REAL_WFP='1'; go test -run '^TestWFPController_Real(NAT)?$' ./internal/policy/` from an elevated shell, and `TestWFPController_RealTraffic` only with every Windows Firewall profile off |
| The test creates Wintun adapters and NetNat objects and assigns a 169.254 /30 to an adapter, which needs the driver and Administrator; the mesh source rewrite test also switches adapters' forwarding on, routes over an adapter, installs WFP filters and takes unsolicited UDP on `10.255.242.1:7002` and `10.255.241.1:7003`, which the Windows Firewall blocks on its own | Skip unless `PLEXD_TEST_REAL_WFP=1` and the token is elevated (`internal/policy/natexempt_windows_test.go`, `TestWFPController_RealNATExemption`), or unless `PLEXD_TEST_REAL_WINTUN=1`, `PLEXD_TEST_REAL_ROUTES=1`, `PLEXD_TEST_REAL_WFP=1` and the token is elevated (`internal/bridge/meshrewrite_windows_test.go`, `TestMeshSourceRewrite_RealWintun`). CI runs the first in the WFP step and the second in its own step after `Set-NetFirewallProfile -All -Enabled False`, and each step fails unless its test passed; locally `$env:PLEXD_TEST_REAL_WFP='1'; go test -run '^TestWFPController_RealNATExemption$' ./internal/policy/`, and `$env:PLEXD_TEST_REAL_WINTUN='1'; $env:PLEXD_TEST_REAL_ROUTES='1'; $env:PLEXD_TEST_REAL_WFP='1'; go test -run '^TestMeshSourceRewrite_RealWintun$' ./internal/bridge/` with every Windows Firewall profile off, each from an elevated shell |
| The test creates a Wintun adapter at `10.255.249.1/30`, writes Name Resolution Policy Table rules, a search list and the Group Policy key, signals machine policy changes and binds `127.0.0.1:53`, which needs LocalSystem and changes the host's resolver configuration | Skip unless `PLEXD_TEST_REAL_RESOLVER=1`, the process token is elevated and the process runs as LocalSystem, as plexd's service does, and skip when Group Policy already configures the table, because the test creates and deletes its key (`internal/meshdns/nrpt_windows_test.go`, `TestNRPTRegistrar_Real`). CI runs it in its own step, as LocalSystem through a scheduled task; locally it is `$env:PLEXD_TEST_REAL_RESOLVER='1'; go test -run TestNRPTRegistrar_Real ./internal/meshdns/` from a shell that runs as LocalSystem |
| The test opens UDP port 123 on the addresses of the host, which needs root on macOS, and on Windows stops and disables the Windows Time service until it ends, which needs Administrator | Skip unless `PLEXD_TEST_REAL_TIMESERVER=1` and `os.Geteuid() == 0` on macOS or an elevated process token on Windows (`internal/timeserver/real_test.go`, `TestTimeServer_RealHost`, built on macOS and Windows alone); it sets no clock and puts the service back as it found it. CI runs it in its own step on both runners and fails the step unless it passed; locally `sudo PLEXD_TEST_REAL_TIMESERVER=1 go test -run TestTimeServer_RealHost ./internal/timeserver/` on macOS, and `$env:PLEXD_TEST_REAL_TIMESERVER='1'; go test -run TestTimeServer_RealHost ./internal/timeserver/` from an elevated shell on Windows |
| The test reserves 100 neighbouring TCP ports of the host and moves the kernel's UDP pick for port 0, which every process shares; reserving needs Administrator, and a reservation outlives a killed test and a reboot | Skip unless `PLEXD_TEST_REAL_PORT_RESERVATION=1` and the process token is elevated (`internal/meshdns/server_windows_test.go`, `TestServer_ListenPortZeroAtReservedTCPPorts`; `test/e2e/mockapi/dnsstub_windows_test.go`, `TestDNSStub_ListenPortZeroAtReservedTCPPorts`). CI runs them in their own step with `-p 1`; locally it is `$env:PLEXD_TEST_REAL_PORT_RESERVATION='1'; go test -p 1 -run 'ListenPortZeroAtReservedTCPPorts' ./internal/meshdns/ ./test/e2e/mockapi/` from an elevated shell with no other test running |
| The test reserves 100 neighbouring UDP ports of the host, moves the kernel's UDP pick for port 0, which every process shares, and then sets a WireGuard manager up on a real Wintun adapter and routes over it; reserving needs Administrator, and a reservation outlives a killed test and a reboot | Skip unless `PLEXD_TEST_REAL_PORT_RESERVATION=1`, `PLEXD_TEST_REAL_WINTUN=1`, `PLEXD_TEST_REAL_ROUTES=1` and the process token is elevated (`internal/bridge/wg_controller_windows_test.go`, `TestPeerRoutes_RealWintunAtReservedUDPPorts`). CI runs it in the port reservation step with `-p 1`; locally it is `$env:PLEXD_TEST_REAL_PORT_RESERVATION='1'; $env:PLEXD_TEST_REAL_WINTUN='1'; $env:PLEXD_TEST_REAL_ROUTES='1'; go test -run TestPeerRoutes_RealWintunAtReservedUDPPorts ./internal/bridge/` from an elevated shell with no other test running |
| The test writes to and reads the real Windows Event Log | Tag the file `//go:build windows` (`internal/logfwd/eventlog_reader_windows_test.go`); it runs in the ordinary step on the Windows runner, under a throwaway source name that leaves no registry entry behind |
| The test renames or removes a file that another handle in the same process holds open | Skip on `runtime.GOOS == "windows"` (`cmd/plexd/cmd/daemonlog_test.go`): `os.OpenFile` there opens without `FILE_SHARE_DELETE`, so Windows refuses both |

Hooks are discovered by their executable bit and executed directly, so they are `#!/bin/sh` scripts; Windows has neither the mode bit nor the interpreter. Windows reports `0666` or `0777` from `Mode().Perm()`, `os.Chmod` there only toggles the read-only attribute, and a read-only directory still accepts writes, so a test that injects a failure that way cannot work.

`shortSocketPath` exists because `t.TempDir()` embeds the test's own name in the path, which overruns the 104-byte `sun_path` limit on macOS for a long-named test.

A shared helper that untagged tests call must itself live in an untagged file, or the package stops compiling on Windows. `internal/actions/helpers_test.go` holds those for that package, `TestMain` among them, so goroutine-leak checking still runs where the tagged files do not build.

The repository's `.gitattributes` sets `* -text`, which stops git from rewriting line endings on a Windows checkout. Without it, `internal/upgrade/testdata/fixture.bin` would be converted to CRLF and no longer match the digest its checked-in Sigstore bundle pins.

## Client-Side Implementation

| Module | Responsibility |
|---|---|
| `internal/registration/` | Generate key pair, exchange bootstrap token for node identity |
| `internal/api/` | SSE stream, receive peer updates with public keys and PSKs, Ed25519 event signature verification |
| `internal/wireguard/` | WireGuard interface management via netlink, apply key and peer configuration |
| `internal/nat/` | STUN discovery, report and receive endpoint updates |
| `internal/peerexchange/` | Peer endpoint exchange protocol |
| `internal/reconcile/` | Periodic full-state comparison: local WireGuard config vs. control plane |
| `internal/actions/` | Remote actions, hook execution engine, checksum verification, file watcher |
| `internal/tunnel/` | SSH server, secure access tunneling, K8s API proxy |
| `internal/nodeapi/` | Local Node API server (Unix socket + optional TCP), auth, state cache, report sync |
| `internal/kubernetes/` | K8s detection, CRD controller, PlexdHook types |
