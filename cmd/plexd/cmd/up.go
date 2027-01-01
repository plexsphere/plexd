package cmd

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/spf13/cobra"

	"github.com/plexsphere/plexd/internal/actions"
	"github.com/plexsphere/plexd/internal/agent"
	"github.com/plexsphere/plexd/internal/agentsettings"
	"github.com/plexsphere/plexd/internal/api"
	"github.com/plexsphere/plexd/internal/auditfwd"
	"github.com/plexsphere/plexd/internal/bridge"
	"github.com/plexsphere/plexd/internal/health"
	"github.com/plexsphere/plexd/internal/hostfw"
	"github.com/plexsphere/plexd/internal/hostinfo"
	"github.com/plexsphere/plexd/internal/integrity"
	"github.com/plexsphere/plexd/internal/kubernetes"
	"github.com/plexsphere/plexd/internal/logfwd"
	"github.com/plexsphere/plexd/internal/meshdns"
	"github.com/plexsphere/plexd/internal/metrics"
	"github.com/plexsphere/plexd/internal/nat"
	"github.com/plexsphere/plexd/internal/nodeapi"
	"github.com/plexsphere/plexd/internal/packaging"
	"github.com/plexsphere/plexd/internal/paths"
	"github.com/plexsphere/plexd/internal/peerexchange"
	"github.com/plexsphere/plexd/internal/policy"
	"github.com/plexsphere/plexd/internal/reconcile"
	"github.com/plexsphere/plexd/internal/registration"
	"github.com/plexsphere/plexd/internal/statestore"
	"github.com/plexsphere/plexd/internal/timeserver"
	"github.com/plexsphere/plexd/internal/tunnel"
	"github.com/plexsphere/plexd/internal/upgrade"
	"github.com/plexsphere/plexd/internal/uplink"
	"github.com/plexsphere/plexd/internal/wireguard"
)

// drainTimeout is the maximum time for graceful shutdown.
const drainTimeout = 30 * time.Second

// sessionEndedReportTimeout bounds a single session_ended report. Sessions are
// closed one after another on shutdown, so this also bounds how long tunnel
// teardown can hold up the drain.
const sessionEndedReportTimeout = 2 * time.Second

// meshDNSRegistrarTimeout bounds each call runAgent makes to the mesh DNS
// registrar itself: the revert of a run that starts no resolver, the shutdown
// after the resolver stops, and the shutdown in the drain. A system bus that
// hangs would otherwise hold up startup, or spend the drain's budget before
// WireGuard is torn down.
const meshDNSRegistrarTimeout = 5 * time.Second

// firewallController indirects the platform-specific constructor so tests can
// drive the pre-flight path without depending on the host's netfilter state.
var firewallController = newFirewallController

// deviceFirewall indirects the platform-specific constructor so tests can hand
// runUp a recording device firewall, or none, on every platform: whether a
// bridge declares user_access_policy depends on it, and the real ones write the
// host's nftables ruleset and pf anchor.
var deviceFirewall = newDeviceFirewall

// wgController indirects the platform-specific constructor so tests can pin a
// failed WireGuard setup without depending on the host's privilege: the
// Windows runner is elevated, and Wintun creates an adapter under any name a
// test configures, the loopback's included.
var wgController = newWGController

// routeController indirects the platform-specific constructor so tests can
// hand runUp a peer router, or none, on every platform: whether the node
// declares area_routes depends on it, and the real controllers program the
// host's routing table.
var routeController = newRouteController

// accessController, meshSourceRewriter, vpnController and buildTunnelProviders
// indirect the platform-specific constructors of what a bridge serves user
// access and site-to-site tunnels with, so tests can hand runUp a recording
// double, or none, on every platform: every start of a bridge removes, through
// them, the interfaces, the source rewrites and the tunnel files an earlier
// run left, and on a host that is a live bridge those are that node's.
var (
	accessController     = newAccessController
	meshSourceRewriter   = newMeshSourceRewriter
	vpnController        = newVPNController
	buildTunnelProviders = newTunnelProviders
)

// areaForwardingFlag indirects the platform-specific constructor so tests can
// hand runUp a forwarding switch, or none, on every platform: whether the
// node declares area_forwarding and runs an area forwarder depends on it, and
// only Linux has a real one, which writes /proc/sys.
var areaForwardingFlag = newAreaForwardingFlag

// newDesktopSessionDeps indirects the build-specific constructor of what desktop
// sessions are served with, so tests see what an attach would read without
// opening a screen.
var newDesktopSessionDeps = desktopSessionDeps

// newTimeServer indirects timeserver.New so tests can hand it another port
// and a stand-in for the NTP servers: the real one answers on UDP port 123 of
// the host and asks the servers the control plane delivers.
var newTimeServer = timeserver.New

// timeServerReturnPath makes plexd up open the mesh firewall for the answers
// of the NTP servers it asks over the mesh, where the platform's backend drops
// them (timeServerNeedsReturnPath). It is a variable so tests pin it on every
// platform.
var timeServerReturnPath = timeServerNeedsReturnPath

// hostFirewallGuard is the host firewall guard plexd up runs
// (internal/hostfw): the set of paths the bridge managers and the area
// transit hand it, the input port the uplink listener hands it, Run, which
// checks the host firewall until the run ends, Blocked, the directions it
// reports to the control plane in the heartbeat, SetInterval, which changes
// the time between two interval checks while Run runs, and Close, which
// sweeps every accept plexd inserted.
type hostFirewallGuard interface {
	hostfw.Paths
	hostfw.InputPorts
	Run(ctx context.Context) error
	Blocked() []api.ForwardingBlocked
	SetInterval(d time.Duration)
	Close() error
}

// buildHostFirewallGuard indirects the platform-specific constructor so tests
// can hand runUp a recording guard, or none, on every platform: whether the
// heartbeat carries forwarding_blocked depends on it, and only Linux builds a
// real one, which inserts into and deletes from the host's nftables ruleset.
var buildHostFirewallGuard = newHostFirewallGuard

// meshDNSRegistrar indirects the platform-specific constructor so tests can
// record what runUp registers without reaching the host's resolver: on Linux
// the registrar talks to systemd-resolved on the system bus, on macOS it
// writes configd's dynamic store with scutil, and on Windows it writes the
// registry, so a revert from a test would drop the live registration of a
// developer machine that runs plexd.
var meshDNSRegistrar = newMeshDNSRegistrar

// meshDNSRevertAtStart makes a start whose resolver listens revert once, before
// a run that resumes its identity first dials the control plane, where the
// platform's registration outlives a killed run
// (meshDNSLeftoversOutliveTheRun). It is a variable so tests pin either start
// on every platform.
var meshDNSRevertAtStart = meshDNSLeftoversOutliveTheRun

var upCmd = &cobra.Command{
	Use:   "up",
	Short: "Start the plexd agent",
	Long: "Start the plexd agent daemon. Registers with the control plane,\n" +
		"connects to the SSE event stream, and enters steady state.",
	RunE: runUp,
}

func init() {
	rootCmd.AddCommand(upCmd)
}

// runUp resolves the context the agent runs under and hands it to runAgent,
// unless the process was started by the host's service manager as a service. On
// Windows that means the Service Control Manager, which needs the status
// protocol runAsService implements; everywhere else runAsService declines and
// the agent runs in the foreground, which is what a systemd or launchd daemon
// is.
func runUp(cmd *cobra.Command, _ []string) error {
	// The command's context is the parent, so a caller that owns one can shut
	// the daemon down without a signal. Under Execute that context is always
	// non-nil; a direct call (a test) may leave it unset.
	parent := cmd.Context()
	if parent == nil {
		parent = context.Background()
	}

	// This has to precede setupLogger, which runAgent calls, because it decides
	// what that logger writes through. It changes nothing unless stderr is the
	// service manager's own log file. The writer is closed on the way out; a
	// line logged after that reopens the path, so nothing is lost.
	if w := useDaemonLogFile(); w != nil {
		defer func() { _ = w.Close() }()
	}

	if handled, err := runAsService(runAgent); handled {
		return err
	}
	return runAgent(parent)
}

// runAgent is the agent itself, from the configuration load to the last log
// line. It ends when ctx is cancelled.
func runAgent(ctx context.Context) error {
	// 1. Parse config and merge the flag and environment overrides on top.
	cfg, cfgFound, err := loadMergedConfig(cfgFile)
	if err != nil {
		return fmt.Errorf("plexd up: %w", err)
	}

	// 2. Set up structured logger. Its level is a variable, so a level set
	// while plexd runs applies to every line logged after it.
	levelVar := new(slog.LevelVar)
	levelVar.Set(parseLogLevel(cfg.LogLevel))
	logger := setupLogger(levelVar)

	// Validate the merged result, not the file: a required value may come from
	// any layer. The warning goes out first so a missing file is named even
	// when validation then fails on a value that file would have supplied.
	warnIfConfigAbsent(cfgFound, cfgFile, cfg.DataDir)
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("plexd up: %w", err)
	}

	// actions_enabled is reported because nothing else announces it. It is the
	// only switch that stops the control plane from running commands and hooks
	// on this node, it defaults to on, and it is reached from three layers
	// (file, absent-file fallback, PLEXD_ACTIONS_ENABLED) — so the effective
	// value belongs in the startup record rather than in an operator's head.
	// rollouts_enabled is reported for the same reason: it decides whether
	// scripts the control plane delivers are installed here, it defaults to
	// on, and it is reached from the file and PLEXD_ACTIONS_ROLLOUTS_ENABLED.
	// agent_settings_accepted and agent_settings_pinned are reported for the
	// same reason: they decide which settings the control plane may change
	// on this node, and they are reached from the file and the
	// PLEXD_AGENT_SETTINGS_* variables.
	logger.Info("starting plexd",
		"version", buildVersion,
		"mode", cfg.Mode,
		"actions_enabled", cfg.Actions.IsEnabled(),
		"rollouts_enabled", cfg.Actions.IsRolloutsEnabled(),
		"agent_settings_accepted", cfg.AgentSettings.Accepts(),
		"agent_settings_pinned", cfg.AgentSettings.Pinned,
	)

	// 2a. Build the policy enforcer and pre-flight its firewall backend before
	// anything reaches the control plane. Installing the deny-by-default
	// baseline is fatal (step 5c) but happens after registration, which spends a
	// redemption of the bootstrap token and persists the identity the control
	// plane hands back — so without this check a node that can never install a
	// chain claims an identity it will never use, and then crash-loops on the
	// same step forever. Where data_dir is ephemeral (a Pod without a persistent
	// volume, a fresh VM image) the restart has no identity to reload and may
	// have no token it can still register with, which strands the deployment
	// until an operator provides one.
	//
	// The probe changes no kernel state and is a no-op whenever the baseline
	// install would be one, so this is an early exit for the fatal case only —
	// the enforcement itself stays where it was.
	policyEngine := policy.NewPolicyEngine(logger)
	// The argument is the Windows adapter name the WinNAT source prefix is read
	// from, and there the configured name is the kernel's. macOS and Linux
	// discard it: their rules take policyIface further down, which wgMgr cannot
	// supply yet — it does not exist this early.
	fwCtrl := firewallController(logger, cfg.WireGuard.InterfaceName)
	// The Windows controller records the host's WFP allow-event setting under
	// data_dir before it changes the setting, and restores it from there once
	// no logged rule is left, at shutdown, and here, at the next start after a
	// crash. The other backends keep no such state, so the assertion leaves
	// them alone.
	if s, ok := fwCtrl.(interface{ SetStateDir(dir string) }); ok {
		s.SetStateDir(cfg.DataDir)
	}
	enforcer := policy.NewEnforcer(policyEngine, fwCtrl, cfg.Policy, logger)
	if err := enforcer.Preflight(); err != nil {
		return fmt.Errorf("plexd up: firewall baseline pre-flight: %s: %w", policyCapabilityHint, err)
	}

	// 2b. Load the CA files of the local endpoints before anything reaches the
	// control plane. Their reporters are built after registration, and a file
	// they cannot load makes a start that can never complete. Registration
	// spends a redemption of the bootstrap token, as 2a explains, so such a
	// start has to stop before it. The reporters load the file again when they
	// are built.
	if err := preflightLocalEndpointTLS(cfg, logger); err != nil {
		return err
	}

	// 3. Create control plane client.
	noteIgnoredProxyEnv(cfg.API, logger)
	client, err := api.NewControlPlane(cfg.API, buildVersion, logger)
	if err != nil {
		return fmt.Errorf("plexd up: create client: %w", err)
	}
	// The discoverer is set before registration, so a first registration
	// whose every route fails looks for uplink Nodes on the site's network
	// too.
	client.SetDiscoverer(newUplinkDiscoverer(cfg, cfg.API.Discovery.IsEnabled(), logger))

	// 4. Register (or load existing identity).
	registrar := newRegistrar(client, cfg.Registration, logger)

	// Under a service manager no signal arrives and this call is harmless; in
	// the foreground it is how Ctrl-C and systemd's SIGTERM reach the drain.
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	// Wait group for all goroutines.
	var wg sync.WaitGroup

	// 4a. Start the health listener before registration begins, so a probe
	// issued during a slow first registration sees 200 on /healthz and 503 on
	// /readyz rather than a connection refused (which the kubelet treats as a
	// liveness failure and restarts the container mid-registration).
	var healthSrv *health.Server
	if cfg.Health.IsEnabled() {
		healthSrv = health.NewServer(cfg.Health, logger)
		healthLn, err := healthSrv.Listen()
		if err != nil {
			// Under hostNetwork: true the address lives in the node's global
			// port space, shared with every other host-networked workload, so
			// a collision is the likely cause and worth naming: the container
			// exits and the failure otherwise reads as a plexd bug.
			return fmt.Errorf("plexd up: health listener cannot bind %s (port already in use on the host network?): %w", cfg.Health.Listen, err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := healthSrv.Serve(ctx, healthLn); err != nil && ctx.Err() == nil {
				// Every other terminal subsystem failure is routed to readiness
				// so the kubelet does not restart the node and tear its data
				// plane down. This one cannot be: without a listener there is no
				// probe target at all, the kubelet fails liveness three times and
				// restarts the container anyway. Cancelling the root context
				// makes that shutdown deliberate and logged, instead of a
				// connection-refused 90 seconds later with no trace of the cause.
				logger.Error("health listener stopped, terminating", "error", err)
				stop()
			}
		}()
	}

	// While registration waits out the rate limit of its bootstrap token,
	// /readyz names the wait instead of "registration pending".
	if healthSrv != nil {
		registrar.SetRateLimitObserver(healthSrv.SetRegistrationRateLimited)
	}

	identity, err := registrar.Register(ctx)
	if err != nil {
		return fmt.Errorf("plexd up: registration: %w", err)
	}

	logger.Info("registered",
		"node_id", identity.NodeID,
		"mesh_ip", identity.MeshIP,
		"pull_signature_required", identity.PullSignatureRequired,
	)
	// A route through the node itself is never ranked: the control plane
	// refuses a heartbeat that names the node as its own path.
	client.SetNodeID(identity.NodeID)

	// ownIP is the mesh address plexd uses. It starts as the identity's, and
	// the mesh address dispatch handler, registered beside the signing key's,
	// moves it when a state pull carries another one. The system.info action
	// and the ingress dial policy read it on every call. The parts below that
	// copy the address at startup follow a move through the same handler.
	ownIP := newOwnMeshIP(identity.MeshIP)

	// The health listener reports ready only once the node holds a registered
	// identity. Register returns a persisted identity without a network
	// round-trip on restart, so this also covers the restart case.
	if healthSrv != nil {
		healthSrv.SetRegistered()
	}

	// The bearer credential is deliberately not set here. Register arms the
	// shared client with the bearer envelope on both of its paths — resumed
	// identity and fresh registration — and that envelope is the only credential
	// the control plane admits (see NodeIdentity.BearerToken). Re-arming it from
	// identity.NodeSecretKey, the raw base64 nsk, is answered with 401 on every
	// subsequent call, which is what this line used to do.

	// 4b. Restore the uplink Nodes the node reaches the control plane
	// through, stored by the last pull that listed them, before anything
	// else needs the control plane: a node whose only path is an uplink
	// Node would otherwise not reach it until a pull, which it cannot make.
	// They are read apart from the rest of the stored state, whatever the
	// restore marker and the maximum age say (see statestore.ReadUplinks),
	// and their access keys open under the node secret key. The pull's list
	// replaces them through the routes' dispatch handler, registered in
	// step 12.
	nsk, err := identity.SecretKey()
	if err != nil {
		return fmt.Errorf("plexd up: %w", err)
	}
	uplinkLogger := logger.With("component", "uplink")
	uplinkRoutes := uplink.NewRoutes(client, identity.NodeID, nsk, uplinkLogger)
	switch entries, keys, err := statestore.ReadUplinks(cfg.DataDir, identity.NodeID); {
	case err == nil:
		uplinkRoutes.Restore(entries, keys)
	case !errors.Is(err, statestore.ErrNoState):
		logger.Warn("stored uplink Nodes not read", "component", "statestore", "error", err)
	}

	// 4c. Restore the settings the control plane delivered, kept in
	// agent-settings.json, right after the uplink Nodes and before any
	// request that follows the registration, so a run that resumes its
	// identity sends its first request on the restored proxy, uplink
	// choice and discovery switch, at the restored log level. The
	// reconciler and the loops on the heartbeat interval are built later:
	// the reconciler takes the restored reconcile interval, and the fan-out
	// hands the restored heartbeat interval to each loop as it registers.
	// The manager applies each pull's agent_settings block from the
	// reconciler's cycle observer, after the state store, and its Run and
	// the reporter's Run start beside the path probe (step 17j). The STUN
	// servers in force live in stunServers, which the path MTU probe (step
	// 5a) and the NAT discoverer (step 5b) read, so a restored list is in
	// place before either asks a server. The NTP servers in force live in
	// the time server, which answers the programs of the host from a
	// restored list before the first pull: a host whose clock is wrong may
	// complete none, because certificate checks fail. It gets the stored
	// time server mark first, so a marked Node opens every address with the
	// restored list. The mark is read as the uplink Nodes are, whatever the
	// restore marker and the maximum age say (see
	// statestore.ReadTimeServer), and a pull's mark replaces it through the
	// time server's dispatch handler, registered in step 12.
	localSettings := localAgentSettings(cfg)
	heartbeatFanout := newIntervalFanout()
	stunServers := nat.NewServerList(cfg.NAT.STUNServers)
	timeSrv := newTimeServer(timeserver.Options{Config: cfg.TimeServer, Logger: logger})
	// The drain closes it too. This one is for a start that fails.
	defer timeSrv.Close()
	switch mark, err := statestore.ReadTimeServer(cfg.DataDir, identity.NodeID); {
	case err == nil && mark != nil:
		timeSrv.SetServe(*mark)
	case err != nil && !errors.Is(err, statestore.ErrNoState):
		logger.Warn("stored time server mark not read", "component", "statestore", "error", err)
	}
	settingsApplier := &agentSettingsApplier{
		levelVar:    levelVar,
		fanout:      heartbeatFanout,
		client:      client,
		cfg:         cfg,
		logger:      logger,
		stunServers: stunServers,
		timeServer:  timeSrv,
	}
	var settingsReporter *agentsettings.Reporter
	agentSettings := newAgentSettingsManager(agentsettings.Options{
		DataDir:          cfg.DataDir,
		NodeID:           identity.NodeID,
		NSK:              nsk,
		Config:           cfg.AgentSettings,
		Local:            localSettings,
		Applier:          settingsApplier,
		Passwords:        client,
		TriggerReconcile: settingsApplier.triggerReconcile,
		Notify:           func() { settingsReporter.Notify() },
		Logger:           logger,
	})
	// The reporter exists before Restore, which notifies it. A Notify
	// before its Run waits for it.
	settingsReporter = agentsettings.NewReporter(identity.NodeID, client, agentSettings, logger.With("component", "agentsettings"))
	agentSettings.Restore()
	if d := agentSettings.HeartbeatInterval(); d != localSettings.HeartbeatInterval {
		heartbeatFanout.set(d)
	}

	// 5. Create Ed25519 verifier from the control plane's signing public key.
	sigKey, err := base64.StdEncoding.DecodeString(identity.SigningPublicKey)
	if err != nil {
		return fmt.Errorf("plexd up: decode signing key: %w", err)
	}
	if len(sigKey) != ed25519.PublicKeySize {
		return fmt.Errorf("plexd up: invalid signing key length: got %d, want %d", len(sigKey), ed25519.PublicKeySize)
	}
	verifier := api.NewEd25519Verifier(identity.SigningKeyID, ed25519.PublicKey(sigKey))
	// Every state pull carries a nonce from here on, and its signature is
	// checked under the key the verifier holds. Once the control plane said
	// it signs, identity.json keeps that, so a restart refuses unsigned pulls.
	client.SetPullVerification(api.PullVerification{
		Verifier: verifier,
		Required: identity.PullSignatureRequired,
		OnRequired: func() error {
			return registration.CommitPullSignatureRequired(cfg.DataDir)
		},
	})

	// 5a. Initialize WireGuard subsystem.
	// A Windows bridge that serves user access or site-to-site rewrites the
	// source of what a provider or a tunnel forwards into the mesh inside
	// this process, between its wireguard-go devices, and the rewriter must
	// know the mesh device among them. The mesh controller wraps a device
	// when it creates it, so it gets the rewriter here, before wgMgr.Setup
	// creates the mesh device. Every other node gets nil and wraps nothing.
	meshRewriter := newMeshRewriter(cfg.Mode == "bridge" && cfg.Bridge.Enabled &&
		(!cfg.Bridge.UserAccessOptedOut() || !cfg.Bridge.SiteToSiteOptedOut()), logger)
	wgCtrl := wgController(logger)
	if s, ok := wgCtrl.(interface{ SetMeshRewriter(*wireguard.MeshRewriter) }); ok && meshRewriter != nil {
		s.SetMeshRewriter(meshRewriter)
	}
	wgMgr := wireguard.NewManager(wgCtrl, cfg.WireGuard, logger)
	wgReady := false
	if wgCtrl != nil {
		// Setup sizes the interface to what the uplink carries, measured with
		// the STUN servers NAT discovery uses, unless wireguard.mtu pins it.
		if probe := meshMTUProbe(cfg.NAT, stunServers); probe != nil {
			wgMgr.SetPathMTUProbe(probe)
		} else if cfg.WireGuard.MTU == 0 {
			logger.Info("mesh mtu detection disabled by nat.enabled")
		}
		if err := wgMgr.Setup(ctx, identity); err != nil {
			logger.Warn("wireguard setup failed, continuing without WireGuard",
				"error", err,
			)
		} else {
			wgReady = true
		}
	}

	// The route controller is built once, here. Every node routes the
	// networks a peer's routed_subnets lists, and the prefixes of its Area
	// routes outside the mesh prefix, through the mesh interface with it, and
	// bridge mode (step 5e) drives the same instance. On Linux it is also the
	// forwarding switch of a border Node (newAreaForwardingFlag, step 8).
	// newRouteController returns an untyped nil only where no implementation
	// exists, and a manager without a router programs the routed subnets as
	// allowed IPs, adds no route and cannot route Areas.
	routeCtrl := routeController(logger, fwCtrl)
	if wgReady && routeCtrl != nil {
		wgMgr.SetPeerRouter(routeCtrl)
	}

	// 5a-1. Edge PSKs. With the interface up, plexd fetches each edge's PSK and
	// programs it on the peer, unless wireguard.edge_psk turns that off for a
	// rolling upgrade: WireGuard needs the same PSK on both ends of a tunnel, so
	// an edge to a node that installs none fails until both ends match.
	var edgePSKs *wireguard.EdgePSKs
	if wgReady {
		if cfg.WireGuard.EdgePSKEnabled() {
			if nsk, err := identity.SecretKey(); err != nil {
				logger.Warn("edge psk disabled, the node secret key does not decode", "error", err)
			} else {
				edgePSKs = wireguard.NewEdgePSKs(client, identity.NodeID, nsk, wgMgr, logger)
				clear(nsk)
			}
		} else {
			logger.Info("edge psk disabled by wireguard.edge_psk")
		}
	}

	// 5a-2. Local endpoint candidates. The candidate publisher (step 24a)
	// reports this node's interface addresses, and the WireGuard reconcile
	// handler orders a peer's candidates on a subnet this node shares first.
	// Both read the interfaces through one filter, which leaves out the mesh
	// interface under both its names and every address of the mesh prefix:
	// a peer dialing one of those would route WireGuard into its own tunnel.
	var candidateFilter nat.CandidateFilter
	if wgReady {
		candidateFilter = nat.CandidateFilter{
			Interfaces:        cfg.NAT.CandidateInterfaces,
			ExcludeInterfaces: []string{cfg.WireGuard.InterfaceName, wgMgr.OSInterfaceName()},
			ExcludePrefix:     wgMgr.MeshPrefix(),
		}
		wgMgr.SetLocalPrefixes(func() ([]netip.Prefix, error) {
			ifaces, err := nat.SystemInterfaces()
			if err != nil {
				return nil, err
			}
			return nat.EligiblePrefixes(ifaces, candidateFilter), nil
		})
	}

	// 5a-3. Mesh DNS. The resolver answers the Domain's mesh names, and the
	// registrar tells the host's resolver to send the mesh zones to it. On
	// Linux it listens on the node's own mesh IP, because a query to a
	// per-link server leaves through the mesh interface, so only a listener
	// on the mesh IP is reached. On macOS it listens on 127.0.0.1, which the
	// dynamic-store entries name, because a Mac cannot reach its own utun
	// mesh IP (meshDNSListensOnLoopback). On Windows it listens on
	// 127.0.0.1, port 53 by default, which the Name Resolution Policy Table
	// rules name: the DNS Client sends to port 53 only, and no WFP filter of
	// plexd matches a query to loopback. The resolver starts only once
	// WireGuard is up. The sockets are bound here so a bind failure is known
	// before the dns block's dispatch handler is registered: a node that
	// cannot answer must not register a server nothing listens on. Step 25a
	// serves them; a startup that aborts before then ends the process, which
	// closes them. Nothing here stops startup or touches readiness, because
	// the mesh works without names. A platform without a registrar runs no
	// resolver and logs nothing about it.
	//
	// A start that runs no resolver reverts the mesh link, whatever the reason,
	// and a start that runs one applies on the first pull. A crash or a kill
	// skips the drain and leaves plexd0 with its registration behind. The next
	// start's WireGuard setup then fails on that device (EEXIST, see step 5c),
	// and without the revert the host would send the mesh zones and the search
	// domain to a port nothing listens on for the whole run. Revert does nothing
	// when the link does not exist. On macOS the utun goes with the process, but
	// the registrar's keys stay in configd's dynamic store, bound to no
	// interface. A start that runs no resolver removes them here, and so does
	// a start whose resolver listens (meshDNSRevertAtStart), before a run that
	// resumed its identity first dials the control plane: with a catch-all the
	// killed run's default-resolver entry would send the control plane's own
	// name to this run's resolver, which refuses every name until the first
	// pull, so that pull might never arrive. A reboot clears the keys as well.
	// On Windows the adapter goes with the process too, but the registrar's
	// rule keys stay until a reboot, and the adapter's search list stays in
	// the registry, where the next run's adapter, whose GUID derives from its
	// name, inherits it. A start reverts both the same way.
	var dnsMgr *meshdns.Manager
	if dnsRegistrar := meshDNSRegistrar(logger); dnsRegistrar != nil {
		dnsIface := wgMgr.OSInterfaceName()
		dnsMeshIP, dnsMeshIPErr := netip.ParseAddr(identity.MeshIP)
		switch {
		case !cfg.DNS.IsEnabled():
			logger.Info("mesh dns disabled by dns.enabled")
			revertMeshDNS(ctx, dnsRegistrar, dnsIface, logger)
		case !wgReady:
			logger.Warn("wireguard unavailable, mesh dns not started")
			revertMeshDNS(ctx, dnsRegistrar, dnsIface, logger)
		case dnsMeshIPErr != nil:
			logger.Warn("mesh dns not started, the mesh ip does not parse",
				"mesh_ip", identity.MeshIP,
				"error", dnsMeshIPErr,
			)
			revertMeshDNS(ctx, dnsRegistrar, dnsIface, logger)
		default:
			mgr := meshdns.NewManager(cfg.DNS, dnsIface, meshDNSListenIP(dnsMeshIP, meshDNSListensOnLoopback), dnsRegistrar, logger)
			if err := mgr.Start(); err != nil {
				logger.Warn("mesh dns listener cannot bind, mesh names are not answered",
					"listen", mgr.Addr().String(),
					"error", err,
					"hint", meshDNSBindHint,
				)
				revertMeshDNS(ctx, dnsRegistrar, dnsIface, logger)
			} else {
				if meshDNSRevertAtStart {
					revertMeshDNS(ctx, dnsRegistrar, dnsIface, logger)
				}
				logger.Info("mesh dns listening", "listen", mgr.Addr().String())
				dnsMgr = mgr
			}
		}
	}

	// 5b. Initialize NAT traversal and peer exchange.
	stunClient := &nat.UDPSTUNClient{Timeout: cfg.NAT.Timeout}
	natDiscoverer := nat.NewDiscoverer(stunClient, cfg.NAT, cfg.WireGuard.ListenPort, logger)
	natDiscoverer.UseServerList(stunServers)
	exchanger := peerexchange.NewExchanger(natDiscoverer, client, cfg.PeerExchange, logger)

	// The policy enforcer addresses the interface by the name the kernel knows
	// it by: pf on macOS matches its rules against the utunN the controller
	// created, not against the configured plexd0. OSInterfaceName returns the
	// configured name on every other platform, so the baseline below and the
	// reconcile handler further down take one name everywhere.
	policyIface := wgMgr.OSInterfaceName()

	// openPinhole opens the mesh firewall between one of plexd's own UDP
	// sockets and one peer, for as long as a desktop stream's relayed path or
	// the time server's socket to an NTP server needs it, through the Enforcer
	// under the same interface name, so that every apply carries it. A target
	// Node opens one from its mesh socket to each bridge a relay offer names.
	// The desktop relay of a bridge (step 5e) opens its pinholes through the
	// Enforcer itself, under the same name.
	openPinhole := func(local netip.AddrPort, remote netip.Addr) (func(), error) {
		return enforcer.OpenPinhole(policy.Pinhole{Interface: policyIface, Local: local, Remote: remote})
	}
	// The time server may ask already, from a list step 4c restored. The path
	// counts from its next query on.
	if timeServerReturnPath {
		timeSrv.SetReturnPath(newTimeServerReturnPath(enforcer, ownIP, openPinhole))
	}

	// 5c. Install the deny-by-default baseline immediately, independent of the
	// reconcile diff. A nil policy yields a default-deny-only ruleset, so the
	// node is never left unfiltered while waiting for the control plane to
	// publish its first policy revision (the differ short-circuits when both
	// snapshots lack a policy block, so the reconcile handler alone would never
	// install a chain). The reconcile handler replaces this baseline once a
	// policy revision arrives.
	//
	// Failure aborts startup. ApplyFirewallRules only returns an error once
	// enforcement was actually requested and a backend exists — the disabled
	// and no-backend cases are no-ops that return nil — so continuing here
	// would bring up WireGuard and join the mesh with no chain installed,
	// exactly the unfiltered state this call exists to prevent.
	//
	// The pre-flight probe in step 2a already cleared the backend, so reaching
	// this failure means the capability was lost between the two calls or the
	// chain itself was refused. It carries the same hint regardless: the operator
	// reading this line has the same two options either way.
	//
	// Gated on the device being this node's mesh interface, not on wgReady:
	// Manager.Setup creates the interface before any of the steps that can fail
	// and rolls none of them back, so a failed setup regularly leaves the
	// device behind — on Linux it usually fails because the device is already
	// there, EEXIST from a run whose teardown never got to it. That node peers,
	// carries mesh traffic and would run unfiltered for the rest of its life:
	// the reconcile handler short-circuits while the policy revision is
	// unchanged, so nothing installs the chain afterwards.
	//
	// The mesh address is what proves the device is ours, and a name alone
	// proves nothing: wireguard.Config never asks whether the configured name
	// is free, so a copy-pasted eth0 or a name a VPN already holds resolves
	// here exactly as a leftover plexd0 does — and this baseline is
	// deny-by-default, so installing it on the node's uplink drops every
	// packet that host forwards.
	//
	// A name this node's mesh address does not answer to is skipped, which is
	// also the Windows case this gate exists for: the backend resolves the
	// adapter through the OS and refuses a chain naming one that was never
	// created, turning a warning macOS and Linux both survive into a fatal
	// abort reported under a hint about Administrator that names the wrong
	// cause. Failing to read the interface table is not that case and aborts:
	// the read is a netlink dump on Linux and answers ENOBUFS on a node with a
	// large, churning link table, so treating it as an absent interface would
	// leave exactly the unfiltered node this call exists to prevent.
	installBaseline := true
	if cfg.Policy.IsEnabled() && !wgReady {
		owned, err := meshInterfaceOwned(policyIface, identity.MeshIP)
		if err != nil {
			return fmt.Errorf("plexd up: resolve the mesh interface for the firewall baseline: %s: %w", policyCapabilityHint, err)
		}
		if !owned {
			logger.Warn("no interface carries the mesh address under the mesh name, skipping the firewall baseline",
				"interface", policyIface,
				"mesh_ip", identity.MeshIP,
			)
			installBaseline = false
		}
	}
	if installBaseline {
		if _, err := enforcer.ApplyFirewallRules(nil, policyIface); err != nil {
			return fmt.Errorf("plexd up: install deny-by-default firewall baseline: %s: %w", policyCapabilityHint, err)
		}
	}

	// The mesh data plane is complete only here: the interface is up and the
	// baseline chain is installed. Readiness is announced at this point rather
	// than next to SetRegistered above, because WireGuard setup failure is
	// non-fatal by design — without this gate a node whose interface never came
	// up would report ready for the rest of its life, and a rolling update
	// would march across the fleet leaving no node with a tunnel.
	//
	// The announcement is a latch, so readiness also gets a check that a
	// background poller re-runs: the interface is kernel state that outlives this
	// function and other actors delete it (a node admin, a kernel upgrade that
	// drops the wireguard module). Without the check a node that lost its tunnel
	// hours after startup keeps reporting ready and the next rolling update
	// sweeps the fleet anyway. The poller is what keeps the cost fixed —
	// net.InterfaceByName dumps the node's whole interface table (one entry per
	// pod veth, bridge and tunnel) and scans it for the name, so running it per
	// probe would let anyone reaching the unauthenticated port drive that dump.
	//
	// The name resolved here is the operating system's, not the configured one:
	// on macOS the controller creates a utun the kernel calls utunN, and that
	// is what net.InterfaceByName finds.
	if healthSrv != nil && wgReady {
		iface := wgMgr.OSInterfaceName()
		healthSrv.SetDataPlaneCheck(ctx, func() error {
			link, err := net.InterfaceByName(iface)
			if err != nil {
				return fmt.Errorf("wireguard interface %s: %w", iface, err)
			}
			if link.Flags&net.FlagUp == 0 {
				return fmt.Errorf("wireguard interface %s is down", iface)
			}
			return nil
		})
		healthSrv.SetDataPlaneReady()
	}

	// 5d. Initialize tunnel subsystem.
	hostKey, err := tunnel.LoadOrGenerateHostKey(cfg.DataDir, logger)
	if err != nil {
		return fmt.Errorf("plexd up: tunnel host key: %w", err)
	}
	jwtVerifier := tunnel.NewEd25519JWTVerifier(ed25519.PublicKey(sigKey))
	meshServer := tunnel.NewMeshServer(cfg.Tunnel, identity.MeshIP, wgMgr.OSInterfaceName(), hostKey, jwtVerifier, logger)
	sessionReporter := &controlPlaneSessionReporter{cp: client, nodeID: identity.NodeID}

	// Report a session_ended row for every close reason (revoke, TTL expiry,
	// local close, node shutdown) via the manager's on-closed callback. The row
	// is the only carrier of a session's byte counters, so the shutdown path
	// must report it too — and by then ctx is already cancelled, hence the
	// detached, bounded context.
	meshServer.SessionManager().SetOnClosed(func(sessionID, reason string, info *tunnel.ClosedSessionInfo) {
		reportCtx, cancelReport := context.WithTimeout(context.WithoutCancel(ctx), sessionEndedReportTimeout)
		defer cancelReport()
		sessionReporter.ReportSessionEnded(reportCtx, sessionID, info, tunnel.TerminatedByFromReason(reason))
	})

	// A tcp tunnel posts session_active rows while it forwards bytes, and a
	// desktop session while its viewer sends input. No control-plane component
	// sees a byte of either, so the rows are what keeps the control plane's
	// idle sweeper away from a session in use.
	meshServer.SessionManager().SetActivityReporter(sessionReporter)

	// Mediated ssh sessions start their processes through the session helper,
	// which Linux and macOS have. Elsewhere ssh entries stay settled as
	// unsupported. A node that serves no ssh sessions skips the wiring, and
	// with it the warning about a missing helper socket; the manager settles
	// its ssh entries as disabled.
	if cfg.Tunnel.Enabled && cfg.Tunnel.SSHSessionsAllowed() {
		if launcher := newSessionLauncher(verifier, logger); launcher != nil {
			meshServer.SessionManager().SetSSHSessionDeps(tunnel.SSHSessionDeps{
				HostKey:  hostKey,
				Keys:     verifier,
				Commands: sessionReporter,
				Launcher: launcher,
			})
		}
	}

	// The peer snapshot keeps the peers of the last pull: a reconcile handler
	// registered with the others further down hands it each pull's peers, and
	// the restore of step 18 the stored ones. The node API lists them (step
	// 12), and desktop sessions look up in it the mesh address of each bridge
	// a relay offer names.
	peerSnap := &peerSnapshot{}
	if wgReady {
		peerSnap.mesh = wgMgr.MeshPrefix()
	}

	// Desktop sessions open the screen through the session helper too, and are
	// served on Linux on amd64 and arm64 only; elsewhere desktop entries stay
	// settled as unsupported. The ssh opt-out does not touch them. A node that
	// refuses desktop sessions still gets the reporter, which posts the
	// turned_off row of each of their entries and attaches, and nothing that
	// could open the screen. A node that serves them also offers the relayed
	// path once WireGuard came up, which is when the heartbeat declares
	// desktop_relay (desktopHeartbeatFeatures, step 8): each attach fetches
	// its relay offer through the session reporter, which binds this node's
	// id, finds each offered bridge's mesh address in the peer snapshot,
	// gathers on the node's current mesh address and opens a pinhole from its
	// mesh socket to each bridge. A node whose WireGuard setup failed gets a
	// zero wiring: it does not declare the feature, so it fetches no relay
	// offer and offers no relayed path.
	var desktopRelayPath desktopRelayWiring
	if wgReady {
		desktopRelayPath = desktopRelayWiring{
			Relays:       sessionReporter,
			PeerMeshAddr: peerSnap.MeshAddr,
			MeshAddr:     wgMgr.MeshIP,
			OpenPinhole:  openPinhole,
		}
	}
	meshServer.SessionManager().SetDesktopSessionDeps(newDesktopSessionDeps(
		cfg.Tunnel.DesktopSessionsAllowed(), verifier, sessionReporter, stunServers.Load, desktopRelayPath, logger))

	// 5d-1. Build the host firewall guard, before the bridge managers that
	// hand it their paths. A forward base chain of another table, such as
	// Docker's ip filter FORWARD with policy drop, drops what this node
	// forwards whatever plexd's own chain says. The guard opens each path
	// with an accept where the host firewall takes its operator's rules, and
	// reports the directions it may not or cannot open in the heartbeat
	// (step 8). It checks nothing before Run (step 17). Only Linux builds
	// one; elsewhere guard is nil and the heartbeat never carries the
	// member. Its interval check follows the heartbeat interval in force.
	guard := buildHostFirewallGuard(cfg, logger)
	if guard != nil {
		heartbeatFanout.add("host firewall guard", guard.SetInterval)
	}
	if !cfg.Policy.OpenHostFirewallEnabled() {
		logger.Info("host firewall opening disabled by policy.open_host_firewall")
	}

	// 5d-2. Build the uplink listener, which serves nothing until a pull
	// assigns this node the uplink role and uplink.enabled consents
	// (#262). With consent it reads the local access keys here, so a key
	// file it cannot use stops plexd up before the reconciler starts. Its
	// tunnels take the node's first-ranked path, the proxy when one is
	// set, never another uplink Node, and the guard opens its port where
	// the host firewall drops it; off Linux there is no guard and nothing
	// to open. The mesh interface and the mesh IP are never reported as
	// its addresses; the mesh IP is read at every scan, because a
	// readdress moves it. While the listener runs, the announcer answers
	// mDNS queries for it on the node's links, never on the mesh
	// interface, unless uplink.announce is false.
	uplinkStatus := uplink.NewStatusTracker()
	uplinkSrv, err := uplink.NewServer(uplink.ServerConfig{
		Config:         cfg.Uplink,
		DataDir:        cfg.DataDir,
		BaseURL:        cfg.API.BaseURL,
		Dial:           client.DialTunnel,
		ConnectTimeout: cfg.API.ConnectTimeout,
		MeshInterface:  wgMgr.OSInterfaceName(),
		MeshIP:         wgMgr.MeshIP,
		Ports:          guard,
		Status:         uplinkStatus,
		NodeID:         identity.NodeID,
		Announcer:      newUplinkAnnouncer(cfg, wgMgr.OSInterfaceName(), uplinkLogger),
		Logger:         uplinkLogger,
	})
	if err != nil {
		return fmt.Errorf("plexd up: %w", err)
	}

	// 5e. Initialize bridge subsystem (conditional on bridge mode).
	var (
		bridgeMgr  *bridge.Manager
		ingressMgr *bridge.IngressManager
		// ingressRules is ingressMgr while the bridge serves public ingress,
		// and nil when it opts out, also while the desktop relay keeps
		// ingressMgr for its TLS claim: what serves and reports ingress rules
		// takes ingressRules.
		ingressRules  *bridge.IngressManager
		userAccessMgr *bridge.UserAccessManager
		s2sMgr        *bridge.SiteToSiteManager
		acmeMgr       *bridge.ACMEManager
		// desktopRelay is nil when the bridge opts out of the desktop relay,
		// and desktopRelayStatus holds the relay's state on every bridge.
		desktopRelay       *bridge.DesktopRelay
		desktopRelayStatus *bridge.DesktopRelayStatusTracker
		// deviceRules applies the device rules of the user access providers.
		// It is nil unless the bridge serves user access with policy
		// enforcement on and the platform has a backend; the heartbeat
		// declares user_access_policy exactly when it is set (step 8).
		deviceRules bridge.DeviceRules
		// vpnReaddress moves the site-to-site tunnels to a new mesh address
		// where a tunnel carries it, and is nil everywhere else.
		vpnReaddress func(context.Context, netip.Addr) error
	)
	if cfg.Mode == "bridge" && cfg.Bridge.Enabled {
		bridgeMgr = bridge.NewManager(routeCtrl, cfg.Bridge, logger)
		bridgeMgr.SetForwardPaths(guard)
		if err := bridgeMgr.Setup(cfg.WireGuard.InterfaceName); err != nil {
			return fmt.Errorf("plexd up: bridge setup: %w", err)
		}
		// Before the reconcile loop, so the relay's first start tries the kernel path.
		bridgeMgr.EnableRelayKernelForwarding()

		// The control plane delivers every user access provider; the keys
		// of the local model still parse and are ignored, so a configuration
		// written for an older plexd keeps starting after an upgrade.
		if keys := cfg.Bridge.ReplacedUserAccessKeys(); len(keys) > 0 {
			logger.Warn("bridge: config: user access keys are ignored, the control plane delivers providers",
				"component", "bridge",
				"keys", keys,
			)
		}
		// The same holds for the keys of the local site-to-site model.
		if keys := cfg.Bridge.ReplacedSiteToSiteKeys(); len(keys) > 0 {
			logger.Warn("bridge: config: site-to-site keys are ignored, the control plane delivers tunnels",
				"component", "bridge",
				"keys", keys,
			)
		}

		// The fetch of the Secrets a bridge reads: the certificates of
		// terminate rules, the join keys of vendor user access providers and
		// the keys of site-to-site tunnels. It is built once, ahead of the
		// three managers, and only when one of them is, the ingress manager
		// the desktop relay alone builds included, so no manager holds a
		// fetch without a client: a bridge that opts out of all three and of
		// the desktop relay reads no node secret key here.
		var secrets nodeSecretFetcher
		if !cfg.Bridge.IngressOptedOut() || !cfg.Bridge.DesktopRelayOptedOut() ||
			!cfg.Bridge.UserAccessOptedOut() || !cfg.Bridge.SiteToSiteOptedOut() {
			bridgeNSK, err := identity.SecretKey()
			if err != nil {
				return fmt.Errorf("plexd up: %w", err)
			}
			secrets = nodeSecretFetcher{client: client, nodeID: identity.NodeID, nsk: bridgeNSK}
		}

		// Ingress manager, with the ACME account its acme rules share and the
		// fetch of its terminate rules' certificates, unless the node opts out
		// of both public ingress, bridge.ingress_enabled: false, and the
		// desktop relay, bridge.desktop_relay_enabled: false. A bridge that
		// opts out of both builds neither manager, so nothing in this process
		// can bind a public TCP port, whatever the pull says. One that opts out
		// of public ingress alone builds both for the desktop relay, which
		// claims the host a pull names on the listener of its TLS port and
		// orders the host's certificate through the account: the manager
		// serves no ingress rule then, and ingressRules stays nil, so neither
		// the ingress handlers nor the ingress reports see it. The state pull
		// configures the account; it holds none until a block names an acme
		// rule or a relay host. The dial policy reads the Enforcer's installed
		// ruleset after a dial to a target failed, to report the failure as
		// policy_denied when the policy blocks it; it enforces nothing.
		if !cfg.Bridge.IngressOptedOut() || !cfg.Bridge.DesktopRelayOptedOut() {
			acmeDir := cfg.Bridge.ACMECacheDir
			if acmeDir == "" {
				acmeDir = filepath.Join(cfg.DataDir, "acme")
			}
			acmeMgr = bridge.NewACMEManager(bridge.ACMEConfig{CacheDir: acmeDir}, logger)
			ingressCtrl := bridge.NewStdIngressController(logger)
			ingressMgr = bridge.NewIngressManager(ingressCtrl, cfg.Bridge, logger, acmeMgr, secrets)
			if _, err := netip.ParseAddr(identity.MeshIP); err != nil {
				logger.Warn("ingress: mesh ip is not an address, a policy-blocked dial is reported by its network error",
					"component", "bridge",
					"mesh_ip", identity.MeshIP,
					"error", err,
				)
			} else {
				ingressMgr.SetDialPolicy(newIngressDialPolicy(enforcer, func() netip.Addr {
					addr, _ := ownIP.Addr()
					return addr
				}))
			}
			if err := ingressMgr.Setup(); err != nil {
				return fmt.Errorf("plexd up: ingress setup: %w", err)
			}
			if !cfg.Bridge.IngressOptedOut() {
				ingressRules = ingressMgr
			}
		}
		logPublicIngressOptOut(logger, cfg.Bridge)

		// Desktop relay (#290), unless the node opts out with
		// bridge.desktop_relay_enabled: false. It serves TURN for desktop
		// streams over UDP on every address of the host, and over TLS under
		// the host a pull names, on the ingress manager's listener of its TLS
		// port with a certificate the ACME account orders. It derives its
		// credential check from the node secret key read in step 4b. Each
		// allocation's socket sits on the current mesh address, bound to the
		// mesh interface by the kernel's name, the one the policy is applied
		// for, and the Enforcer opens a pinhole from it toward the stream's
		// target for as long as the allocation lives. Start binds the UDP port;
		// a port another socket holds reads bind_failed with one Error line,
		// and the reporter of step 17d binds again before each periodic report.
		// The tracker is set here, before that reporter runs, so its first
		// report goes out at once: serving or bind_failed, or opted_out on a
		// bridge that opts out, which opens no relay socket and claims no host.
		desktopRelayStatus = bridge.NewDesktopRelayStatusTracker()
		if !cfg.Bridge.DesktopRelayOptedOut() {
			relay, err := bridge.NewDesktopRelay(bridge.DesktopRelayDeps{
				NodeID:        identity.NodeID,
				NSK:           nsk,
				UDPPort:       cfg.Bridge.DesktopRelayUDPPort,
				TLSPort:       cfg.Bridge.DesktopRelayTLSPort,
				MeshIP:        wgMgr.MeshIP,
				MeshInterface: policyIface,
				Pinholes:      enforcer,
				Status:        desktopRelayStatus,
				Ingress:       ingressMgr,
				ACME:          acmeMgr,
			}, logger)
			if err != nil {
				return fmt.Errorf("plexd up: %w", err)
			}
			desktopRelay = relay
			desktopRelay.Start()
		} else {
			desktopRelayStatus.SetOptedOut()
			logger.Info("desktop relay: opted out by bridge.desktop_relay_enabled, no relay socket is opened",
				"component", "bridge",
			)
		}

		// User access manager, unless the node opts out with
		// bridge.user_access_enabled: false. It serves the providers the
		// state pull enables: a WireGuard interface with a kept key under
		// <data_dir>/user-access for each wireguard provider, and the vendor
		// client of each tailscale or netbird provider, joined with the key
		// its Secret holds. Linux rewrites the source of what a provider
		// forwards into the mesh with nftables, macOS with pf, and Windows
		// inside this process with meshRewriter, between a wireguard
		// provider's device and the mesh device. On Windows a tailscale or
		// netbird provider gets no rewrite: its vendor client's adapter is
		// no device of this process, and the vendor documents that what the
		// client forwards leaves with the host's address. The mesh interface
		// is the kernel's name, utunN on macOS, which forwarding and the
		// rewrite take, and macOS, whose host has one forwarding knob, gives
		// back each pair it claims.
		// With policy enforcement on, deviceRules judges what the devices of
		// a provider with rules send into the mesh and to the bridge's mesh
		// address: in nftables on Linux, in pf on macOS and in meshRewriter
		// on Windows. The manager has the rules in force before the
		// provider's interface forwards anything. The vendor clients route
		// in user space on macOS and Windows, where no backend sees what
		// their devices send, so a tailscale or netbird provider with rules
		// is not served there. With policy.enabled: false the manager gets
		// no deviceRules and serves every provider unfiltered.
		// Setup first removes the interfaces and rewrites a killed process
		// left behind. An opted-out bridge builds no manager and removes
		// them all the same, so no interface of an earlier process keeps a
		// port open. The device rules an earlier run left go after them on a
		// bridge that opts out or runs without policy enforcement; on every
		// other one the manager's first Apply ends by removing those of each
		// interface it judges no provider on.
		deviceFW := deviceFirewall(fwCtrl, meshRewriter, enforcer.ConnLogger())
		if !cfg.Bridge.UserAccessOptedOut() {
			if cfg.Policy.IsEnabled() && deviceFW != nil {
				deviceRules = policy.NewDeviceEnforcer(deviceFW, enforcer.ConnLogger(),
					wgMgr.OSInterfaceName(), wgMgr.MeshPrefix(), logger)
			}
			userAccessMgr = bridge.NewUserAccessManager(bridge.UserAccessDeps{
				Access:   accessController(logger, meshRewriter),
				Routes:   routeCtrl,
				Rewriter: meshSourceRewriter(routeCtrl, fwCtrl, meshRewriter),
				Keys:     bridge.NewInterfaceKeyStore(filepath.Join(cfg.DataDir, "user-access")),
				Secrets:  secrets,
				Clients: map[string]bridge.UserAccessClient{
					api.UserAccessKindTailscale: bridge.NewTailscaleProvider(bridge.NewStdCommandExecutor(), logger),
					api.UserAccessKindNetbird:   bridge.NewNetbirdProvider(bridge.NewStdCommandExecutor(), logger),
				},
				MeshInterface:            wgMgr.OSInterfaceName(),
				MeshCIDR:                 userAccessMeshCIDR(wgMgr.MeshPrefix()),
				ReleaseForwarding:        forwardingKnobIsShared,
				ForwardPaths:             guard,
				DeviceRules:              deviceRules,
				VendorTrafficOnInterface: vendorTrafficOnInterface,
				Logger:                   logger,
			})
			if err := userAccessMgr.Setup(); err != nil {
				return fmt.Errorf("plexd up: user access setup: %w", err)
			}
			if !cfg.Policy.IsEnabled() {
				removeDeviceRules(deviceFW, logger)
				logger.Info("user access: policy enforcement is off, device traffic is forwarded unfiltered",
					"component", "bridge",
				)
			}
		} else {
			if err := bridge.CleanupUserAccess(accessController(logger, meshRewriter), meshSourceRewriter(routeCtrl, fwCtrl, meshRewriter)); err != nil {
				logger.Error("bridge: user access: clean up failed",
					"component", "bridge",
					"error", err,
				)
			} else {
				// After a failed clean-up an interface may still forward,
				// and its device rules are what judges it.
				removeDeviceRules(deviceFW, logger)
			}
			logger.Info("user access: opted out by bridge.user_access_enabled, no provider is served",
				"component", "bridge",
			)
		}

		// Site-to-site manager, unless the node opts out with
		// bridge.site_to_site_enabled: false. It serves the tunnels the
		// state pull enables: a WireGuard interface with a kept key under
		// <data_dir>/site-to-site for each wireguard tunnel, an xfrm
		// interface and a strongSwan connection file in swanctl_conf_dir,
		// <run dir>/swanctl by default, for each ipsec tunnel, and a tun
		// device with an openvpn process for each openvpn tunnel, each
		// joined with the key its Secret holds. macOS and Windows serve
		// wireguard tunnels alone: newTunnelProviders builds no ipsec or
		// openvpn provider there, whose links are Linux kernel features, so
		// such a tunnel reads kind_not_served. Windows rewrites with
		// meshRewriter, as for user access, and the NAT exempter, the WFP
		// controller, exempts each tunnel's adapter from the bridge NAT with
		// a 169.254 /30 and a NetNat object of its own while the bridge NAT's
		// object covers the mesh prefix, so what a mesh node sends to the
		// site keeps its source; it is nil on every other platform. The mesh
		// interface and the forwarding claim are the user access manager's.
		// Setup first removes the links, files and NAT exemptions a killed
		// process left behind; the rewrites went with the user access
		// cleanup above, which resets the rewrites both managers share. An
		// opted-out bridge builds no manager and removes them all the same,
		// so no link of an earlier process keeps a port open.
		swanctlDir := cfg.Bridge.SwanctlConfDir
		if swanctlDir == "" {
			swanctlDir = filepath.Join(paths.RunDir(), "swanctl")
		}
		vpnCtrl := vpnController(logger, identity.MeshIP, meshRewriter)
		tunnelProviders := buildTunnelProviders(swanctlDir, logger)
		natExempter := newNATExempter(fwCtrl)
		if !cfg.Bridge.SiteToSiteOptedOut() {
			s2sMgr = bridge.NewSiteToSiteManager(bridge.SiteToSiteDeps{
				VPN:               vpnCtrl,
				Routes:            routeCtrl,
				Rewriter:          meshSourceRewriter(routeCtrl, fwCtrl, meshRewriter),
				NATExempter:       natExempter,
				Keys:              bridge.NewInterfaceKeyStore(filepath.Join(cfg.DataDir, "site-to-site")),
				Secrets:           secrets,
				Providers:         tunnelProviders,
				MeshInterface:     wgMgr.OSInterfaceName(),
				MeshCIDR:          userAccessMeshCIDR(wgMgr.MeshPrefix()),
				ReleaseForwarding: forwardingKnobIsShared,
				ForwardPaths:      guard,
				Logger:            logger,
			})
			if err := s2sMgr.Setup(); err != nil {
				return fmt.Errorf("plexd up: site-to-site setup: %w", err)
			}
		} else {
			if err := bridge.CleanupSiteToSite(vpnCtrl, tunnelProviders, natExempter); err != nil {
				logger.Error("bridge: site-to-site: clean up failed",
					"component", "bridge",
					"error", err,
				)
			}
			logger.Info("site-to-site: opted out by bridge.site_to_site_enabled, no tunnel is served",
				"component", "bridge",
			)
		}
		vpnReaddress = newVPNReaddresser(vpnCtrl, s2sMgr)

		logger.Info("bridge subsystem initialized",
			"relay", cfg.Bridge.RelayEnabled,
			"ingress", !cfg.Bridge.IngressOptedOut(),
			"user_access", !cfg.Bridge.UserAccessOptedOut(),
			"site_to_site", !cfg.Bridge.SiteToSiteOptedOut(),
			"desktop_relay", !cfg.Bridge.DesktopRelayOptedOut(),
		)
	}

	// 6. Create SSE manager.
	sseMgr := api.NewSSEManager(client, verifier, logger)

	// Register signing_key_rotated SSE handler to update verifier keys.
	sseMgr.RegisterHandler(api.EventSigningKeyRotated, signingKeyRotatedHandler(verifier, logger))

	// 7. Create reconciler. It starts at the reconcile interval in force,
	// a restored delivered one included, and the agent settings set a
	// delivered one through it from then on.
	reconcileCfg := cfg.Reconcile
	reconcileCfg.Interval = agentSettings.ReconcileInterval()
	reconciler := reconcile.NewReconciler(client, reconcileCfg, logger)
	settingsApplier.setReconciler(reconciler)

	// Wire the reconciler as the SSE reconcile trigger so the client covers
	// replay gaps with one full pull per successful connect, and honor the
	// configured SSE idle timeout and pull-only re-probe cadence. cfg.API is
	// post-ApplyDefaults here, so both durations are non-zero.
	sseMgr.SetReconcileTrigger(reconciler)
	sseMgr.SetIdleTimeout(cfg.API.SSEIdleTimeout)
	sseMgr.SetReprobeInterval(cfg.API.SSEReprobeInterval)

	// Key rotator: completes rotate_keys signals against POST /v1/keys/rotate.
	// The typed device variable keeps the interface a true nil when WireGuard is
	// unavailable, so rotation still commits and reconciles without a device.
	var device agent.DeviceKeyUpdater
	if wgReady {
		device = wgMgr
	}
	// A completed rotation is the contract's third re-fetch trigger for edge
	// PSKs, so the rotator's reconcile trigger marks them stale first.
	var rotationTrigger agent.ReconcileTrigger = reconciler
	if edgePSKs != nil {
		rotationTrigger = rotationReconcileTrigger{rt: reconciler, psks: edgePSKs}
	}
	rotator := agent.NewKeyRotator(client, identity, cfg.DataDir, device, rotationTrigger, logger)

	// Register rotate_keys SSE handler (starts a single-flight key rotation;
	// the rotator triggers the reconcile itself after the swap). Unlike the
	// heartbeat flag, which repeats every interval and is rate-limited by the
	// rotator's cooldown, the SSE event arrives once per rotation decision, so
	// it rotates immediately via RotateNow. ctx is the runUp context so the
	// rotation outlives this event handler returning.
	sseMgr.RegisterHandler(api.EventRotateKeys, func(_ context.Context, _ api.Envelope) error {
		logger.Info("rotate_keys received via SSE, starting key rotation")
		go func() {
			if err := rotator.RotateNow(ctx); err != nil {
				logger.Error("key rotation failed", "error", err)
			}
		}()
		return nil
	})

	// Register policy SSE handler (needs reconciler as trigger).
	sseMgr.RegisterHandler(api.EventPolicyUpdated, policy.HandlePolicyUpdated(reconciler))

	// The control plane's pull (the reconciler snapshot) is authoritative, so
	// bridge_config_updated carries an opaque payload and only triggers a
	// reconcile. Registered unconditionally: the bridge reconcile handlers apply
	// whatever bridge subtree the snapshot carries, regardless of local config.
	sseMgr.RegisterHandler(api.EventBridgeConfigUpdated, bridge.HandleBridgeConfigUpdated(reconciler))

	// Every remaining pull-authoritative event simply requests a reconcile: the
	// snapshot is the source of truth, so the payloads are opaque. One shared
	// closure covers the node_state_updated contract type and the peer-family
	// types from the documented-coming taxonomy. action_request and
	// session_setup join them as push-latency optimisations: the dispatch and
	// the session themselves are delivered in the pull's executions and sessions
	// blocks, the events only pull them forward. session_revoked and
	// session_connect are registered with the session dispatcher below, because
	// the first closes the session it names and the second opens a connection
	// for it.
	// node_secrets_updated carries the node's full secret inventory, but the
	// inventory also rides the pull's secrets block, which feeds the node API's
	// secret index, so the event only pulls that forward too: an event that
	// arrives late can never roll the index back.
	triggerReconcile := func(_ context.Context, _ api.Envelope) error {
		reconciler.TriggerReconcile()
		return nil
	}
	for _, eventType := range []string{
		api.EventNodeStateUpdated,
		api.EventActionRequest,
		api.EventSessionSetup,
		api.EventNodeSecretsUpdated,
		api.EventPeerRegistered,
		api.EventPeerPSKAssigned,
		api.EventPeerDeregistered,
		api.EventPeerEndpointChanged,
		api.EventPeerKeyRotated,
	} {
		sseMgr.RegisterHandler(eventType, triggerReconcile)
	}

	selfChecksum, err := integrity.SelfChecksum()
	if err != nil {
		return fmt.Errorf("plexd up: binary checksum: %w", err)
	}
	// Both operations that carry this digest declare it `format: byte`, so the
	// wire form is the raw 32 bytes in base64 — the hex form this package works
	// in is refused (heartbeat: 400 binary_checksum_empty, capabilities: 400
	// binary_checksum_invalid).
	wireChecksum, err := integrity.WireChecksum(selfChecksum)
	if err != nil {
		return fmt.Errorf("plexd up: binary checksum: %w", err)
	}
	platform := hostinfo.Read(logger)
	logger.Info("heartbeat reports the node platform and control-plane path",
		"os", platform.OS, "arch", platform.Arch, "kernel", platform.Kernel,
		"distribution", platform.Distribution)

	// 8. Create heartbeat service.
	hbCfg := agent.HeartbeatConfig{
		Interval: cfg.Heartbeat.Interval,
		NodeID:   identity.NodeID,
	}
	hbCfg.ApplyDefaults()
	if err := hbCfg.Validate(); err != nil {
		return fmt.Errorf("plexd up: %w", err)
	}
	heartbeat := agent.NewHeartbeatService(hbCfg, client, logger)
	heartbeatFanout.add("heartbeat", heartbeat.SetInterval)
	heartbeat.SetReconcileTrigger(reconciler)
	heartbeat.SetOnRotateKeys(func() {
		logger.Info("heartbeat signaled key rotation, starting key rotation")
		go func() {
			if err := rotator.Rotate(ctx); err != nil {
				logger.Error("key rotation failed", "error", err)
			}
		}()
	})

	// The heartbeat declares these features, in this order. The list is
	// fixed for the run, except area_forwarding, which follows the
	// forwarding switch of the mesh interface on every heartbeat and is
	// therefore appended last:
	//
	//   - mesh_readdress when the node can follow a changed mesh address
	//     while it runs: the interface came up and the WireGuard manager can
	//     replace its address (wgMgr.CanReaddress). The control plane moves a
	//     node only once it declared the feature.
	//   - area_routes when the node applies the Areas of its Domain: the
	//     interface came up on an IPv4 mesh address and the manager has a
	//     peer router (wgMgr.CanRouteAreas), which routes the prefixes of an
	//     Area route outside the mesh prefix through the mesh interface.
	//   - desktop_relay when the node offers the relayed path of desktop
	//     sessions: the build serves desktop sessions (Linux on amd64 and
	//     arm64, see desktopHeartbeatFeatures), the node's operator allows
	//     them (tunnel.enabled and tunnel.desktop_sessions_enabled), and the
	//     interface came up, so the node has the mesh address its relayed
	//     path gathers on. The control plane issues a desktop session whose
	//     direct path is disabled only to a node that declared it.
	//   - user_access_policy when the node applies the device rules of its
	//     user access providers: it is a bridge that serves user access,
	//     policy.enabled is not false, and the platform has a backend
	//     (newDeviceFirewall). It does not depend on the interface: without
	//     one every provider with rules is down with policy_not_applied, so
	//     no device sends anything unjudged. The control plane lets a policy
	//     whose source is a provider or a device open a destination node only
	//     while the bridge declared it.
	//   - area_forwarding when the node also forwards as a border Node:
	//     area_routes is declared, wireguard.area_forwarding is not false, the
	//     platform has a forwarding switch (newAreaForwardingFlag, Linux
	//     only), and the switch of the mesh interface can be written or
	//     already reads a value other than 0 (ProbeTransit). A marked node
	//     that does not declare it is no border Node for the control plane.
	//
	// Two Info lines say at start why a Linux node that declares area_routes
	// does not declare area_forwarding; the second is what a container with
	// CAP_NET_ADMIN and a read-only /proc/sys logs when the switch reads 0.
	// areaForwardingDeclaration logs when the feature is declared, and
	// withdrawn or declared again later. macOS and Windows have no forwarding
	// switch and log nothing.
	//
	// DECISION: the declaration follows from what the node can do. The
	// Domain admin consents to each move with allow_readdress and marks the
	// border Nodes of an Area, and the only key is wireguard.area_forwarding,
	// which defaults to on (per the author, #220): the mark is enough on a
	// host nobody configured, and an explicit false keeps a host from
	// forwarding other Nodes' traffic. A node whose interface carries the
	// host /32 fallback of the WireGuard manager declared nothing before and
	// declares area_routes now. A control plane that predates features
	// refuses its heartbeat with 400 malformed_heartbeat_request, which the
	// decision on agent.HeartbeatService (#248) accepts: the control plane is
	// upgraded first.
	//
	// DECISION: area_forwarding is checked again for every heartbeat (per
	// the author, #276), rather than fixed for the run. A switch plexd
	// cannot write, as in a container on a forwarding host, cannot be raised
	// again once a host operator lowers it, so the next heartbeat withdraws
	// the feature and the control plane stops routing another Area's
	// traffic through a node that drops it. The check costs one open of the
	// switch per heartbeat, and one read of its 2 bytes when it cannot be
	// written.
	//
	// Beside the features, every heartbeat reports the node's platform and
	// the path it reaches the control plane on (#261). The platform is read
	// once per run, above: the kernel release and the distribution change
	// only with a reboot or an upgrade, and either one restarts plexd. The
	// path is read from the client for every heartbeat, one atomic load, so
	// the heartbeat names the path the client moved to since the last one.
	areaFlag := areaForwardingFlag(routeCtrl)
	var heartbeatFeatures []string
	if wgReady && wgMgr.CanReaddress() {
		heartbeatFeatures = append(heartbeatFeatures, api.FeatureMeshReaddress)
	}
	var areaDecl *areaForwardingDeclaration
	if wgReady && wgMgr.CanRouteAreas() {
		heartbeatFeatures = append(heartbeatFeatures, api.FeatureAreaRoutes)
		switch {
		case areaFlag == nil:
			// No forwarding switch on this platform: nothing to declare.
		case !cfg.WireGuard.AreaForwardingEnabled():
			logger.Info("area forwarding disabled by wireguard.area_forwarding")
		default:
			// The first check logs before the first heartbeat, and hands a
			// guard that is nil off Linux over as a nil hostfw.Paths.
			areaDecl = newAreaForwardingDeclaration(areaFlag, cfg.WireGuard.InterfaceName, guard, logger)
			areaDecl.check()
		}
	}
	heartbeatFeatures = append(heartbeatFeatures, desktopHeartbeatFeatures(cfg.Tunnel.DesktopSessionsAllowed(), wgReady)...)
	if deviceRules != nil {
		heartbeatFeatures = append(heartbeatFeatures, api.FeatureUserAccessPolicy)
	}
	heartbeat.SetBuildRequest(func() api.HeartbeatRequest {
		// The shared slice is never appended to: each heartbeat that
		// declares area_forwarding gets a list of its own.
		features := heartbeatFeatures
		if areaDecl != nil && areaDecl.check() {
			features = slices.Concat(heartbeatFeatures, []string{api.FeatureAreaForwarding})
		}
		return buildHeartbeatRequest(wireChecksum, buildVersion, exchanger.LastResult(), features, blockedOf(guard), platform, client.Path())
	})

	// 9. Create the integrity verifier. The executor uses it for hook
	// execution, and step 20c runs its baseline checks of the binary, the
	// hooks directory and the SSH host key. An empty binary_path means the
	// running executable, resolved through symlinks; a configured one is used
	// as written.
	if cfg.Integrity.IsEnabled() && cfg.Integrity.BinaryPath == "" {
		selfPath, err := integrity.SelfPath()
		if err != nil {
			return fmt.Errorf("plexd up: integrity binary path: %w", err)
		}
		cfg.Integrity.BinaryPath = selfPath
	}
	integrityStore, err := integrity.NewStore(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("plexd up: integrity store: %w", err)
	}
	integrityVerifier := integrity.NewVerifier(cfg.Integrity, integrityStore, &controlPlaneReporter{cp: client}, logger)

	// Record start time for uptime calculations.
	startTime := time.Now()

	// Build the release fetcher and Sigstore verifier for service.upgrade, and
	// the controller both service actions restart the daemon through: systemd
	// here, launchd on macOS, the Service Control Manager on Windows. The
	// empty InstallConfig is the default installation, which is the one this
	// process is running from. The release holder holds the state pull's
	// plexd_release block: a service.upgrade of the version it pins for this
	// host downloads from the control plane's mirror instead of the channel.
	// The upgrade helper is plexd-upgrade-helper.service: where systemd runs
	// it, service.upgrade stages the release in <data_dir>/upgrade and the
	// helper replaces the binary from outside the unit's sandbox. It is nil on
	// macOS and Windows, where the binary is replaced in place.
	upgradeFetcher := upgrade.NewFetcher(cfg.Upgrade)
	releaseHolder := upgrade.NewReleaseHolder(logger.With("component", "upgrade"))
	upgradeVerifier, err := upgrade.NewVerifier(cfg.Upgrade)
	if err != nil {
		return fmt.Errorf("plexd up: upgrade verifier: %w", err)
	}
	svcCtl := packaging.NewService(packaging.NewServiceManager(logger), packaging.InstallConfig{})
	upgradeHelper := packaging.NewUpgradeHelper(upgrade.StageDir(cfg.DataDir))

	// The platform system reader serves both diagnostics.collect and the
	// metrics collector, so it is built once. It is nil where no reader exists.
	sysReader := newSystemReader(logger)

	// 10. Create action executor and register built-in actions.
	executor := actions.NewExecutor(cfg.Actions, client, integrityVerifier, logger)

	nodeInfo := &agentNodeInfo{nodeID: identity.NodeID, meshIP: ownIP}
	executor.RegisterBuiltin("diagnostics.collect", "Collect system diagnostics (CPU, memory, disk, network)",
		[]api.ActionParam{
			{Name: "include_network", Type: "bool", Required: false, Default: "true", Description: "Include network interface info"},
			{Name: "include_processes", Type: "bool", Required: false, Default: "true", Description: "Include process listing"},
		}, actions.DiagnosticsCollect(sysReader))
	executor.RegisterBuiltin("diagnostics.ping_peer", "Ping a mesh peer and report latency",
		[]api.ActionParam{
			{Name: "peer_id", Type: "string", Required: true, Description: "Peer mesh IP address"},
			{Name: "count", Type: "string", Required: false, Default: "1", Description: "Number of pings"},
		}, actions.PingPeer(nodeInfo))
	executor.RegisterBuiltin("diagnostics.traceroute_peer", "Traceroute to a mesh peer",
		[]api.ActionParam{
			{Name: "peer_id", Type: "string", Required: true, Description: "Peer mesh IP address"},
			{Name: "max_hops", Type: "string", Required: false, Default: "15", Description: "Maximum number of hops"},
		}, actions.DiagnosticsTraceroutePeer(nodeInfo))
	executor.RegisterBuiltin("service.restart", "Restart plexd through the host's service manager", nil, actions.ServiceRestart(svcCtl))
	executor.RegisterBuiltin("service.reload_config", "Reload configuration without restart", nil, actions.ServiceReloadConfig())
	executor.RegisterBuiltin("service.upgrade", "Upgrade plexd to a specified version",
		[]api.ActionParam{
			{Name: "version", Type: "string", Required: true, Description: "Target version"},
			{Name: "checksum", Type: "string", Required: upgrade.ChecksumRequired(),
				Description: "Expected SHA-256 checksum; may be left out when the state pull's plexd_release names the version and this platform"},
		}, actions.ServiceUpgrade(upgradeFetcher, pinnedReleases{releaseHolder, client}, upgradeVerifier, svcCtl, upgradeHelper))
	executor.RegisterBuiltin("system.info", "Report OS, kernel, hardware, and runtime info", nil, actions.GatherInfo(nodeInfo))
	executor.RegisterBuiltin("health.check", "Run all health checks and report status",
		[]api.ActionParam{
			{Name: "include_peers", Type: "bool", Required: false, Default: "true", Description: "Include per-peer status"},
		}, actions.HealthCheck(&agentHealthProvider{startTime: startTime, wgMgr: wgMgr, meshServer: meshServer}))
	executor.RegisterBuiltin("mesh.reconnect", "Tear down and re-establish all mesh tunnels", nil,
		actions.MeshReconnect(&agentMeshReconnector{reconciler: reconciler}))
	executor.RegisterBuiltin("config.dump", "Return the local configuration (secrets redacted)", nil,
		actions.ConfigDump(&agentConfigProvider{cfg: cfg}))
	logRingBuffer := logfwd.NewRingBuffer(logfwd.DefaultRingBufferCapacity)
	executor.RegisterBuiltin("logs.snapshot", "Capture recent logs and return as compressed archive",
		[]api.ActionParam{
			{Name: "lines", Type: "string", Required: false, Description: "Number of lines (default 100, max 10000)"},
			{Name: "since", Type: "string", Required: false, Description: "Duration filter (e.g. 5m, 1h)"},
		}, actions.LogsSnapshot(&agentLogProvider{ringBuffer: logRingBuffer}))

	// 10a. Build the installer of the hooks the control plane rolls out. It
	// fetches each version the pull's hooks block lists with the NSK, verifies
	// it under the Domain signing key the verifier holds, installs it into
	// <data_dir>/hooks, and pins it in the executor. A constructor error costs
	// the rolled-out hooks, not the agent: builtins and hand-placed hooks run as
	// they did before rollouts existed.
	var rolloutInstaller *actions.RolloutInstaller
	if installer, err := actions.NewRolloutInstaller(cfg.Actions, cfg.DataDir, identity.NodeID, client, verifier, executor, logger); err != nil {
		logger.Error("rolled-out hooks disabled", "error", err)
	} else {
		rolloutInstaller = installer
	}

	// Build what reports the capability manifest to the control plane. The
	// manifest carries the binary version and digest, the SSH host-key
	// fingerprint the integrity correlator watches for rotation, the declared
	// hooks, the published hook versions the installer could not install, and
	// two inventories. builtin_actions is the executor's name-sorted
	// action list, sent whole: the builtins registered above sit far below the
	// contract's 128-action and 64-parameter caps. plexd_hooks carries the
	// PlexdHook resources a pod finds in its ServiceAccount's namespace, kept
	// current by plexdHooks. Outside a cluster that costs one environment lookup,
	// and a failed boot list only leaves the key off. The same detection gives a
	// pod the PlexdHook runner, which runs a dispatched plexd_hook entry as a
	// Kubernetes Job on the pod's node; everywhere else the executor has none and
	// rejects such an entry as unsupported_action_type.
	//
	// The reporter calls this closure on every attempt, so a retry sends the
	// newest content. The exception is a manifest the control plane refuses for
	// its hook metadata: while the content stays the same, a retry carries the
	// short form with that metadata left off. The reporter starts at step 20a,
	// after the boot scan below, which is what puts the hooks on disk in the
	// first manifest.
	kubeEnv := (&kubernetes.DefaultDetector{Logger: logger}).Detect()
	plexdHooks := newPlexdHookInventory(ctx, kubeEnv, newInClusterHookLister, logger)
	// Set once, here, before the dispatcher is registered below, so no entry
	// reaches the executor ahead of its runner.
	if runner := newPlexdHookRunner(kubeEnv, identity.NodeID, cfg.Actions.MaxOutputBytes, logger); runner != nil {
		executor.SetPlexdHookRunner(runner)
	}
	capabilityReporter := agent.NewCapabilityReporter(identity.NodeID, client, func() api.CapabilityManifestRequest {
		capsActions, capsHooks := executor.Capabilities()
		// nil leaves the key off, which the control plane stores as no errors.
		var rolloutErrors []api.HookRolloutError
		if rolloutInstaller != nil {
			rolloutErrors = rolloutInstaller.Errors()
		}
		return api.CapabilityManifestRequest{
			BinaryVersion:         buildVersion,
			BinaryChecksum:        wireChecksum,
			SSHHostKeyFingerprint: tunnel.HostKeyFingerprint(hostKey),
			DeclaredHooks:         declaredHooks(capsHooks, logger),
			PlexdHooks:            plexdHooks.snapshot(),
			BuiltinActions:        capsActions,
			HookRolloutErrors:     rolloutErrors,
		}
	}, logger)

	// 11. Create hook watcher.
	hookWatcher := actions.NewHookWatcher(
		cfg.Actions.HooksDir,
		func(hooks []api.HookInfo) {
			executor.SetHooks(hooks)
			capabilityReporter.Notify()
		},
		func(hookName, oldChecksum, newChecksum string) {
			logger.Warn("hook integrity change detected",
				"hook", hookName,
				"old_checksum", oldChecksum,
				"new_checksum", newChecksum,
			)
		},
		logger,
	)

	// 11a. Create the watcher of the rollout directory while rolled-out hooks are
	// on. It feeds the executor's rollout set the way hookWatcher feeds the
	// local one, so a hook the installer pinned reaches dispatch and the
	// manifest. With rollouts refused, Load empties the directory and no pass
	// installs anything, so there is nothing to watch.
	var rolloutWatcher *actions.HookWatcher
	if rolloutInstaller != nil && cfg.Actions.IsRolloutsEnabled() {
		rolloutWatcher = actions.NewRolloutHookWatcher(
			cfg.Actions.RolloutHooksDir,
			func(hooks []api.HookInfo) {
				executor.SetRolloutHooks(hooks)
				capabilityReporter.Notify()
			},
			func(hookName, oldChecksum, newChecksum string) {
				logger.Warn("hook integrity change detected",
					"hook", hookName,
					"source", api.HookSourceRollout,
					"old_checksum", oldChecksum,
					"new_checksum", newChecksum,
				)
			},
			logger,
		)
	}

	// A pass that installed, removed, or changed the rollout errors rescans the
	// rollout directory at once rather than leaving it to the watch, whose
	// events arrive debounced and not at all when the watch could not start.
	// The rescan notifies the reporter through onChange, and the explicit
	// Notify covers a change to the errors alone.
	if rolloutInstaller != nil {
		rolloutInstaller.SetOnChange(func() {
			if rolloutWatcher != nil {
				if _, err := rolloutWatcher.Reload(); err != nil {
					logger.Warn("rolled-out hook rescan failed", "error", err)
				}
			}
			capabilityReporter.Notify()
		})
	}

	// Restore what the installer put into the rollout directory before this
	// process started, ahead of the boot scan, so the scan finds only recorded
	// files and each is already pinned to the checksum it was delivered with.
	// A failure costs the rolled-out hooks until a later pass creates the
	// directory, not the agent.
	if rolloutInstaller != nil {
		if err := rolloutInstaller.Load(); err != nil {
			logger.Error("actions: rollout: load failed", "error", err)
		}
	}

	// Scan hooks_dir and the rollout directory before anything can read the hook
	// list. The reconciler starts ahead of the watch and a dispatch it delivers
	// must not meet an empty list, and the first scan pins each hand-placed
	// hook's integrity anchor. One scan covers both directories, so boot waits
	// for them within one bootHookScanTimeout.
	hookDirs := &hookDirsReloader{local: hookWatcher, rollout: rolloutWatcher, executor: executor}
	bootHookScan(ctx, hookDirs.Reload, bootHookScanTimeout, logger)

	// 12. Create node API server. The node secret key was read in step 4b.
	cfg.NodeAPI.SecretAuthEnabled = true
	nodeAPISrv := nodeapi.NewServer(cfg.NodeAPI, client, nsk, logger)
	nodeAPISrv.SetActionProvider(executor)
	nodeAPISrv.SetHookReloader(hookDirs)

	// Hand the node API the peer snapshot of step 5d and the policy view. The
	// policy view reads the Enforcer's record, so GET /v1/policies shows the
	// applied ruleset rather than the block of the last pull.
	nodeAPISrv.SetPeerProvider(peerSnap)
	nodeAPISrv.SetPolicyProvider(policyView{source: enforcer})

	// Publish the SSE delivery mode as node-API cache metadata so `plexd status`
	// surfaces it, and feed it to the health listener's readiness state. Seed it
	// once so both read streaming from startup, then update them on every
	// transition (e.g. into pull-only on a 501 descope).
	publishDeliveryMode := deliveryModePublisher(nodeAPISrv.Cache(), logger)
	onModeChange := publishDeliveryMode
	if healthSrv != nil {
		// SetOnModeChange holds a single callback slot: fan the transition out
		// to both the node-API cache metadata and the health listener's
		// readiness state.
		onModeChange = func(m api.DeliveryMode) {
			publishDeliveryMode(m)
			healthSrv.SetDeliveryMode(m)
		}
	}
	sseMgr.SetOnModeChange(onModeChange)
	onModeChange(sseMgr.Mode())

	// When the heartbeat parks on a credential the control plane keeps
	// refusing, gate the shared client and surface the refusal in `plexd
	// status` and readiness; an accepted probe lifts all three again. The
	// heartbeat starts below, so the callback is in place before its first send.
	heartbeat.SetOnCredentialRefused(credentialRefusedPublisher(client, nodeAPISrv.Cache(), healthSrv))

	// Register nodeapi reconcile handler so cache updates on drift. The pull is
	// authoritative: node_state_updated triggers a reconcile (see above), and
	// this handler refreshes the node API cache from the resulting snapshot.
	reconciler.RegisterHandler(nodeAPISrv.ReconcileHandler())

	// The pull carries the Domain signing key on every successful cycle. It is
	// installed into the verifier that checks envelopes and the session tokens
	// of ssh and desktop sessions and persisted, first among the dispatch
	// handlers, so the rest of the cycle already runs under it. A node enrolled
	// before its Domain had a key of its own learns the key here.
	reconciler.RegisterDispatchHandler(signingKeyDispatchHandler(verifier, cfg.DataDir, api.NodeStateSigningKey{
		KeyID:     identity.SigningKeyID,
		PublicKey: identity.SigningPublicKey,
	}, logger))

	// The pull carries the node's mesh address on every successful cycle as
	// well. A changed one is replaced on the mesh interface in place, then
	// every part that holds a copy follows, and the identity files keep it.
	// It runs right after the signing key, ahead of the session dispatcher,
	// the mesh DNS handler and the WireGuard reconcile handler, so the rest of
	// the cycle already runs on the new address. Without WireGuard the
	// interface cannot follow, and the handler only commits the address for
	// the next start.
	var meshInterface func(netip.Addr) error
	if wgReady {
		meshInterface = wgMgr.Readdress
	}
	var meshAddressFollowers []meshAddressFollower
	if dnsMgr != nil {
		meshAddressFollowers = append(meshAddressFollowers, meshAddressFollower{
			name: "mesh-dns",
			apply: func(ctx context.Context, addr netip.Addr) error {
				return dnsMgr.Rebind(ctx, meshDNSListenIP(addr, meshDNSListensOnLoopback))
			},
		})
	}
	meshAddressFollowers = append(meshAddressFollowers, meshAddressFollower{
		name: "sessions",
		apply: func(_ context.Context, addr netip.Addr) error {
			meshServer.SessionManager().SetMeshIP(addr.String())
			return nil
		},
	})
	if vpnReaddress != nil {
		meshAddressFollowers = append(meshAddressFollowers, meshAddressFollower{name: "site-to-site", apply: vpnReaddress})
	}
	if meshRewriter != nil {
		meshAddressFollowers = append(meshAddressFollowers, meshAddressFollower{
			name: "mesh-rewriter",
			apply: func(_ context.Context, addr netip.Addr) error {
				meshRewriter.SetMeshAddress(wgMgr.OSInterfaceName(), addr)
				return nil
			},
		})
	}
	reconciler.RegisterDispatchHandler(meshAddressDispatchHandler(meshAddressDeps{
		Own:       ownIP,
		DataDir:   cfg.DataDir,
		Persisted: identity.MeshIP,
		Interface: meshInterface,
		Followers: meshAddressFollowers,
		Logger:    logger,
	}))

	// The pull's secrets block is the node's secret inventory, names and
	// versions only. It replaces the node API's secret index on every
	// successful cycle, drift or not, so GET /v1/state/secrets lists what the
	// node may read; node_secrets_updated only pulls it forward (see above).
	reconciler.RegisterDispatchHandler(nodeAPISrv.SecretIndexDispatchHandler())

	// The pull's hooks block lists the published hook versions the node should
	// run. The installer only takes the block here and installs on its own
	// goroutine, so a slow fetch never holds back the executions block below. A
	// dispatch cannot name a hook before the manifest reports it, so a version
	// installed after this cycle's dispatches loses nothing.
	if rolloutInstaller != nil {
		reconciler.RegisterDispatchHandler(rolloutInstaller.Handle)
	}

	// Action dispatches are consumed from the pull's executions block on every
	// successful cycle, drift or not: the block is a delivery queue that
	// redelivers each entry until its execution settles through the callback.
	// The release holder takes the pull's plexd_release block right before,
	// so a service.upgrade reads the block of the pull that carried it.
	dispatcher := actions.NewDispatcher(executor, identity.NodeID, logger)
	reconciler.RegisterDispatchHandler(releaseHolder.Handle)
	reconciler.RegisterDispatchHandler(dispatcher.Handle)

	// Mediated-access sessions are consumed from the pull's sessions block on
	// every successful cycle too, but that block is desired state: a session is
	// provisioned when its entry appears, with a listener for a tcp session, and
	// torn down when the entry drains, unless a verified session_revoked event
	// closed it first (registered below).
	sessionDispatcher := tunnel.NewDispatcher(meshServer.SessionManager(), sessionReporter, logger)
	reconciler.RegisterDispatchHandler(sessionDispatcher.Handle)

	// A verified session_revoked event names the session the control plane
	// revoked, so the dispatcher closes that session at once and reports the
	// reason the event carries, then pulls. The drain stays the teardown for a
	// revocation whose event never arrives. Registered before sseMgr.Start, like
	// every other SSE handler.
	sseMgr.RegisterHandler(api.EventSessionRevoked, sessionDispatcher.SessionRevokedHandler(reconciler))

	// A verified session_connect event asks for one connection of a live ssh or
	// desktop session, so the dispatcher opens it to the control plane and
	// serves the session's login or a viewer's attach on it. It carries no
	// desired state and triggers no pull. Registered whatever the tunnel
	// configuration says, so a node that serves no ssh sessions logs why it
	// opens nothing instead of dropping the event, and the attach to a desktop
	// session this node turned off is answered with turned_off.
	sseMgr.RegisterHandler(api.EventSessionConnect, sessionDispatcher.SessionConnectHandler(&controlPlaneSessionConnector{cp: client, nodeID: identity.NodeID}))

	// The reachability block is the control plane's own verdict about this node,
	// not desired state: it is observed and logged on every successful pull, and
	// never stored or converged on. A node whose heartbeats stop being admitted
	// while its state pulls keep succeeding has no other way to learn that.
	reconciler.RegisterDispatchHandler(reconcile.NewReachabilityObserver(logger).Handle)

	// The dns block names the hosts the mesh resolver answers for. It is taken
	// on every successful pull, drift or not: the differ does not track it, and
	// a pull that changed no name must still retry a registration that failed.
	// Only a resolver that listens takes it (step 5a-3).
	if dnsMgr != nil {
		reconciler.RegisterDispatchHandler(dnsMgr.Handle)
	}

	// Edge PSKs are fetched on every successful pull, drift or not: a failed
	// fetch must retry without failing the WireGuard reconcile handler, which
	// would hold the snapshot back on every control plane that does not serve
	// the operation. Dispatch handlers run before the reconcile handlers, so a
	// new peer's PSK is in the store when the WireGuard handler adds the peer.
	if edgePSKs != nil {
		reconciler.RegisterDispatchHandler(wireguard.EdgePSKDispatchHandler(edgePSKs))
	}

	// The restore of step 18 calls the failure-detection handler, which
	// exists only when the interface came up, and the policy handler.
	var failureDetectionHandler reconcile.DispatchHandler

	// The area forwarder exists only when the interface came up on a platform
	// with a forwarding switch, and the drain closes it. A node whose
	// interface did not come up declares no area_routes, so its pulls carry
	// no area block.
	var areaForwarder *bridge.AreaForwarder

	// Register the WireGuard reconcile handler only when the interface came up.
	// A handler that fails every cycle would hold back the reconciler snapshot,
	// so the fingerprint short-circuit could never converge on such hosts. The
	// handshake reporter (step 17a), the tunnel collector (step 13), endpoint
	// selection (step 17b) and the endpoint candidate publisher (step 24a)
	// need the same device and are skipped on the same condition, so this one
	// line accounts for all five.
	if wgReady {
		// The Domain's failure-detection time is taken on every pull, drift
		// or not, and tunes endpoint selection's relay watch and its watch of
		// the bridges of shared subnets (step 17b). A pull without the block
		// keeps the value the last one carried, and a node that never
		// received one keeps the built-in timing and watches no bridge. The
		// restore of step 18 hands it the stored block too.
		failureDetectionHandler = wireguard.FailureDetectionDispatchHandler(wgMgr)
		reconciler.RegisterDispatchHandler(failureDetectionHandler)

		// The typed lookup keeps the interface a true nil when edge PSKs are
		// off, as the rotator's device variable does.
		var psksLookup wireguard.EdgePSKLookup
		if edgePSKs != nil {
			psksLookup = edgePSKs
		}
		reconciler.RegisterHandler(wireguard.ReconcileHandler(wgMgr, psksLookup))

		// The area forwarder follows the area block of each pull on a node
		// with a forwarding switch (Linux): a border Node forwards between
		// its peers ahead of its rules, and every other node that applies
		// Areas drops what would pass between them. It is registered directly
		// after the WireGuard handler, so a cycle writes the peers and the
		// Area routes before it raises the switch. Its rules take policyIface,
		// the name the policy handler syncs and the withdraw handler
		// withdraws, because Enforcer.SetTransit applies the installed ruleset
		// again for the interface it is given; its switch takes the
		// configured name, as the probe of step 8 does. It forwards as a
		// border Node only while the heartbeat declares area_forwarding,
		// which it reads on every Apply from the last check of step 8's
		// areaDecl, false when there is none, and treats a pull's border
		// true as no border Node otherwise. A withdrawal makes no call by
		// itself: the switch reads 0 already, and the pull whose border
		// turned false once the control plane stored the heartbeat moves the
		// node to the block state.
		//
		// The restore of step 18 and a withdrawal reach it through the
		// reconciler, as a pull does: Reconciler.Restore hands the stored
		// area block (restoreStoredState) to the reconcile handlers, and a
		// withdrawal hands them a snapshot without one, which puts the node
		// back into its state before Areas. A platform without a switch builds
		// no forwarder: it declares no area_forwarding, so the control plane
		// makes it no border Node, and its policy backend renders no transit
		// rule.
		if areaFlag != nil {
			areaForwarder = bridge.NewAreaForwarder(areaFlag, enforcer, cfg.WireGuard.InterfaceName, policyIface, areaDecl.Declared, logger)
			reconciler.RegisterHandler(bridge.AreaForwardingReconcileHandler(areaForwarder))
		}
	} else {
		logger.Warn("wireguard unavailable, skipping peer reconcile handler, handshake reports, tunnel metrics, endpoint selection and endpoint candidates")
	}

	// Register the policy dispatch handler. It runs on every successful pull,
	// so a block the Enforcer could not apply is applied again on the next
	// pull instead of being stored as converged, and a failed apply never
	// holds back the rest of the snapshot. Dispatch handlers run before the
	// reconcile handlers, so a new ruleset is in place before the WireGuard
	// handler changes peers in the same cycle.
	policyHandler := policy.DispatchHandler(enforcer, policyIface)
	reconciler.RegisterDispatchHandler(policyHandler)

	// A node whose last successful pull is older than the maximum age the
	// control plane set withdraws its policy along with its peers and its
	// bridge block, and waits behind the default deny until a pull succeeds.
	// The policy lives on the dispatch seam, so the reconciler withdraws it
	// through this handler.
	reconciler.RegisterWithdrawHandler(func(context.Context) error {
		return enforcer.Withdraw(policyIface)
	})

	// The state store keeps the desired state of every successful pull in
	// data_dir, so the restore of step 18 can apply it after a restart
	// without the control plane. It writes from the cycle observer, after the
	// handlers, so a pull that kills the process while it is applied is never
	// stored. The edge-PSK envelopes and the uplink Nodes' access key
	// envelopes go with it, sealed under the NSK.
	stateStore := statestore.New(cfg.DataDir, identity.NodeID, logger)
	var sealedEdgePSKs func() []wireguard.SealedEdgePSK
	if edgePSKs != nil {
		sealedEdgePSKs = edgePSKs.Sealed
	}
	// The agent settings manager observes the same cycle after the store:
	// every pull that succeeded confirms a path change on trial, and the
	// pull's agent_settings block applies from there. The store's observer
	// runs inside a recover of its own, so a panic in it cannot keep the
	// manager from counting the pull and roll back a path that works.
	storeObserver := stateStore.Observer(sealedEdgePSKs, uplinkRoutes.Stored, timeSrv.Mark, reconciler.MaxAgeSeconds)
	reconciler.SetCycleObserver(func(ctx context.Context, desired *api.NodeStateSnapshot) {
		observeContained(ctx, logger, storeObserver, desired)
		agentSettings.Observe(ctx, desired)
	})

	// Register the peer snapshot reconcile handler for node API queries.
	reconciler.RegisterHandler(func(_ context.Context, desired *api.NodeStateSnapshot, _ reconcile.StateDiff) error {
		peerSnap.update(desired.Peers)
		return nil
	})

	// Register bridge reconcile handlers (conditional). The relay handler runs
	// whenever bridge mode does: the state pull starts and stops the relay,
	// and with local consent off (a nil relay) the handler says that the
	// control plane asks for one. It records the relay's state on the
	// manager's tracker, which the reporter of step 17d sends. The ingress
	// handler runs whenever bridge mode does as well: it serves the block the
	// pull enables, and on a bridge that opts out of public ingress (nil
	// ingressRules, though the desktop relay may hold an ingress manager) it
	// only says that the control plane enables rules. The desktop relay
	// handler hands the relay each pull's bridge.desktop_relay block and its
	// peers, and touches nothing on a bridge that opts out of the relay (a
	// nil relay). The user access and site-to-site handlers do the same for
	// their blocks.
	//
	// The restore of step 18 hands the stored secret inventory to the three
	// inventory handlers before it applies the stored bridge block, as a
	// pull does, so a part whose Secret the control plane serves comes up
	// at the restore instead of going down until a later pull.
	var secretInventoryHandlers []reconcile.DispatchHandler
	if bridgeMgr != nil {
		reconciler.RegisterHandler(bridge.RelayReconcileHandler(bridgeMgr.Relay(), bridgeMgr.RelayStatusTracker(), logger))
		if ingressRules != nil {
			// A rotated certificate Secret changes only the secrets block,
			// which reports no drift, so the inventory reaches the manager on
			// every successful pull, ahead of the reconcile handlers.
			inventory := bridge.IngressSecretInventoryHandler(ingressRules)
			secretInventoryHandlers = append(secretInventoryHandlers, inventory)
			reconciler.RegisterDispatchHandler(inventory)
		}
		reconciler.RegisterHandler(bridge.IngressReconcileHandler(ingressRules, logger))
		// The reconciler calls its handlers in the order they were
		// registered, in a pull's cycle and at the restore of step 18 alike,
		// so the ingress handler applies a cycle's rules before the relay
		// handler sets its claim on the same listeners: a port the rules
		// freed is then reported free in the same cycle, not one late.
		reconciler.RegisterHandler(bridge.DesktopRelayReconcileHandler(desktopRelay, logger))
		if userAccessMgr != nil {
			// The same holds for the Secret of a vendor provider, and a
			// provider that is down is retried on every successful pull, so
			// no reconcile cycle fails for one.
			inventory := bridge.UserAccessPullHandler(userAccessMgr)
			secretInventoryHandlers = append(secretInventoryHandlers, inventory)
			reconciler.RegisterDispatchHandler(inventory)
		}
		reconciler.RegisterHandler(bridge.UserAccessReconcileHandler(userAccessMgr, logger))
		if s2sMgr != nil {
			// The same holds for the Secret of a tunnel, and a tunnel that
			// is down is retried on every successful pull.
			inventory := bridge.SiteToSitePullHandler(s2sMgr)
			secretInventoryHandlers = append(secretInventoryHandlers, inventory)
			reconciler.RegisterDispatchHandler(inventory)
		}
		reconciler.RegisterHandler(bridge.SiteToSiteReconcileHandler(s2sMgr, logger))
	}

	// The uplink role is open to every node, not to bridges alone. Its
	// handler runs on every successful pull, so a failed key load, key
	// fetch or bind is retried at the next one, and a pull without the
	// uplink block leaves the role as it is. The access keys' secrets are
	// sealed under the node secret key and kept in memory only.
	uplinkKeys := uplink.NewKeys(client, identity.NodeID, nsk, uplinkLogger)
	reconciler.RegisterDispatchHandler(uplink.DispatchHandler(uplinkSrv, uplinkKeys, cfg.Uplink.Enabled, uplinkLogger))
	// The same block lists the uplink Nodes the node may reach the control
	// plane through. Their handler hands the client the usable entries and
	// fetches their access keys, kept in memory and, sealed, in the stored
	// state.
	reconciler.RegisterDispatchHandler(uplink.RoutesDispatchHandler(uplinkRoutes))

	// Any node can be marked as a time server. The mark goes to the time
	// server on every successful pull, and the state store's observer reads
	// it back from there. The NTP servers follow in the same cycle, from the
	// agent settings manager's observer.
	reconciler.RegisterDispatchHandler(timeserver.DispatchHandler(timeSrv, logger))

	// 13. Create metrics collectors and manager. The tunnel collector reads the
	// mesh device, so it exists only when the interface came up. The typed
	// reader variable keeps the interface a true nil otherwise, which is what
	// buildMetricsCollectors checks: a nil *wgTunnelStatsReader stored in it
	// would compare non-nil and register a collector that fails every cycle.
	var tunnelReader metrics.TunnelStatsReader
	if wgReady {
		tunnelReader = &wgTunnelStatsReader{mgr: wgMgr}
	}
	metricsCollectors := buildMetricsCollectors(tunnelReader, sysReader, startTime, logger)

	var metricsReporter metrics.MetricsReporter = metrics.NewPlatformReporter(client, logger)
	if cfg.Metrics.LocalEndpoint.URL != "" {
		localMetrics, err := metrics.NewLocalReporter(cfg.Metrics.LocalEndpoint, client, nsk, identity.NodeID, logger)
		if err != nil {
			return fmt.Errorf("plexd up: %w", err)
		}
		metricsReporter = metrics.NewMultiReporter(metricsReporter, localMetrics, logger)
		logger.Info("local endpoint enabled", "pipeline", "metrics", "url", cfg.Metrics.LocalEndpoint.URL,
			"tls_ca_file", cfg.Metrics.LocalEndpoint.TLSCAFile)
	}
	metricsMgr := metrics.NewManager(cfg.Metrics, metricsCollectors, metricsReporter, identity.NodeID, logger)

	// 14. Create log forwarding sources and forwarder. Without a platform
	// source nothing reads plexd's own output back, as on Linux without
	// journalctl in a container. The connection lines of logged policy and
	// device rules, and their minute summary, then reach the forwarder
	// through a queue, and plexd's other lines stay on stderr.
	hostname, _ := os.Hostname()
	var logSources []logfwd.LogSource
	if src := newSystemLogSource(hostname, logger); src != nil {
		logSources = append(logSources, src)
	} else if cfg.LogFwd.Enabled {
		queue := logfwd.NewQueueSource(hostname)
		logSources = append(logSources, queue)
		enforcer.ConnLogger().ForwardTo(queue.Add)
	}
	for _, pattern := range cfg.LogFwd.FilePatterns {
		logSources = append(logSources, logfwd.NewFileSource(pattern, hostname, logger))
	}
	var logReporter logfwd.LogReporter = logfwd.NewPlatformReporter(client, logger)
	if cfg.LogFwd.LocalEndpoint.URL != "" {
		localLogs, err := logfwd.NewLocalReporter(cfg.LogFwd.LocalEndpoint, client, nsk, identity.NodeID, logger)
		if err != nil {
			return fmt.Errorf("plexd up: %w", err)
		}
		logReporter = logfwd.NewMultiReporter(logReporter, localLogs, logger)
		logger.Info("local endpoint enabled", "pipeline", "logfwd", "url", cfg.LogFwd.LocalEndpoint.URL,
			"tls_ca_file", cfg.LogFwd.LocalEndpoint.TLSCAFile)
	}
	logForwarder := logfwd.NewForwarder(cfg.LogFwd, logSources, logReporter, identity.NodeID, hostname, logger)
	logForwarder.SetRingBuffer(logRingBuffer)

	// 15. Create audit forwarding sources and forwarder.
	var auditSources []auditfwd.AuditSource
	auditSources = append(auditSources, auditfwd.NewProcessSource(hostname))
	var auditReporter auditfwd.AuditReporter = auditfwd.NewPlatformReporter(client, logger)
	if cfg.AuditFwd.LocalEndpoint.URL != "" {
		localAudit, err := auditfwd.NewLocalReporter(cfg.AuditFwd.LocalEndpoint, client, nsk, identity.NodeID, logger)
		if err != nil {
			return fmt.Errorf("plexd up: %w", err)
		}
		auditReporter = auditfwd.NewMultiReporter(auditReporter, localAudit, logger)
		logger.Info("local endpoint enabled", "pipeline", "auditfwd", "url", cfg.AuditFwd.LocalEndpoint.URL,
			"tls_ca_file", cfg.AuditFwd.LocalEndpoint.TLSCAFile)
	}
	auditForwarder := auditfwd.NewForwarder(cfg.AuditFwd, auditSources, auditReporter, identity.NodeID, hostname, logger)

	// Wire forwarder status providers to the node API server.
	nodeAPISrv.SetLogStatus(&logForwarderStatus{fwd: logForwarder})
	nodeAPISrv.SetAuditStatus(&auditForwarderStatus{fwd: auditForwarder})

	// Publish the mesh/bridge/user-access/ingress/site-to-site status blocks as
	// per-key state reports through the node API cache and syncer. These blocks
	// were removed from the heartbeat in issue #19 and re-homed here (issue #23),
	// so they keep their old heartbeat cadence rather than a new config knob.
	statusInterval := cfg.Heartbeat.Interval
	if statusInterval == 0 {
		statusInterval = agent.DefaultHeartbeatInterval
	}
	statusReports := &statusReportPublisher{
		publisher:     nodeAPISrv,
		peerCount:     wgMgr.PeerIndex().Count,
		bridgeMgr:     bridgeMgr,
		userAccessMgr: userAccessMgr,
		ingressMgr:    ingressRules,
		s2sMgr:        s2sMgr,
		ifaceName:     cfg.WireGuard.InterfaceName,
		listenPort:    cfg.WireGuard.ListenPort,
		interval:      statusInterval,
		logger:        logger.With("component", "status-reports"),
	}
	heartbeatFanout.add("status reports", statusReports.SetInterval)

	// 16. Start SSE manager.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := sseMgr.Start(ctx, identity.NodeID); err != nil {
			logger.Error("SSE manager stopped", "error", err)
		}
		// Start returning means event delivery is over for this process: the
		// reconnect engine gives up only on a permanent failure (403, 404),
		// without ever transitioning the delivery mode, so readiness
		// would otherwise keep reporting the last mode while nothing arrives.
		// The ctx guard keeps an ordinary shutdown from flapping readiness.
		if healthSrv != nil && ctx.Err() == nil {
			healthSrv.SetDeliveryStopped()
		}
	}()

	// 17. Start heartbeat.
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = heartbeat.Run(ctx)
	}()

	// 17a. Start handshake reporter. It ticks at the heartbeat's interval
	// because the contract asks for one report per heartbeat interval, and it
	// runs beside the heartbeat rather than inside it so a slow report never
	// delays the liveness signal. Without the interface there is no device to
	// read, and a reporter that fails every tick would only log.
	if wgReady {
		handshakeReporter := agent.NewHandshakeReporter(hbCfg.Interval, identity.NodeID, client, wgMgr, logger)
		heartbeatFanout.add("handshake reporter", handshakeReporter.SetInterval)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = handshakeReporter.Run(ctx)
		}()
	}

	// 17b. Start endpoint selection. It tries each peer's dial order until a
	// handshake completes, reading the same device as the handshake reporter.
	// A peer connected over its relay is probed with a datagram the host
	// routes into the mesh interface, so a relay that stopped forwarding is
	// dialed again within the Domain's failure-detection time, or within
	// about a minute when the control plane sends none. Under a
	// failure-detection time it also watches the bridges of shared subnets,
	// and moves a subnet off a bridge whose path stayed dead for that time
	// to the next live bridge of its entry.
	if wgReady {
		wgMgr.SetRelayProbe(wireguard.SendRelayProbe)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = wgMgr.RunEndpointSelection(ctx, wireguard.EndpointSelectionInterval)
		}()
	}

	// 17c. Start the mesh MTU re-probe. Setup measured the uplink once; the
	// loop measures it again, because an uplink can get worse after startup
	// (LTE failover, a laptop changing networks) and a mesh MTU it no longer
	// carries is lost without an error.
	if wgReady {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = wgMgr.RunMTUProbe(ctx, wireguard.MTUProbeInterval)
		}()
	}

	// 17d. Start the relay, ingress, user access, site-to-site and desktop
	// relay status reporters on a bridge. The relay status reporter sends
	// what the relay handler records on the tracker from a goroutine of its
	// own, so a slow control plane never delays a reconcile cycle, and it
	// ticks at the heartbeat's interval because the control plane keeps a
	// report in force only while it is repeated within three of them. It
	// does not wait for wgReady: the relay binds a UDP socket of its own and
	// needs no WireGuard device. Cancelling ctx makes it send a last stopped
	// report, bounded by 5 s, and the wg.Wait of the shutdown sequence waits
	// for it. The ingress status reporter sends whether this bridge opts out
	// of public ingress and, unless it does, the listener, certificate and
	// last dial of each ingress rule the ingress manager reports: at once, on
	// every change of the rule entries at most once per 5 s, and at the
	// heartbeat's interval. It sends nothing at shutdown: the control plane
	// keeps the report, and what it says never gates what the ingress handler
	// serves. The user access status
	// reporter does the same for user access: whether this bridge opts out and,
	// unless it does, whether each provider the user access manager holds is
	// up, why not, and for a wireguard provider its public key and connected
	// devices; a change of the connected devices alone waits for the interval.
	// The site-to-site status reporter does the same for site-to-site tunnels:
	// whether this bridge opts out and, unless it does, whether each tunnel the
	// site-to-site manager holds is up, why not, whether its remote site
	// answers, and for a wireguard tunnel its public key; a change of whether a
	// remote site answers alone waits for the next pull or the interval. The
	// desktop relay status reporter sends the state step 5e set on its tracker
	// at once, then on every change of the relay over UDP or of its tls
	// member, and at the heartbeat's interval: serving or bind_failed with the
	// UDP port, or opted_out on a bridge that opts out of the relay. Before
	// each periodic report it binds the relay's UDP port again while the last
	// bind failed, so a port freed meanwhile reads serving in that report. It
	// sends nothing at shutdown: the contract has no stopped state, and a
	// report ages out after three heartbeat intervals. A node outside bridge
	// mode starts none of them.
	if bridgeMgr != nil {
		relayStatusReporter := bridge.NewRelayStatusReporter(statusInterval, identity.NodeID, client, bridgeMgr.RelayStatusTracker(), logger)
		heartbeatFanout.add("relay status reporter", relayStatusReporter.SetInterval)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = relayStatusReporter.Run(ctx)
		}()

		// An opted-out bridge has no ingress rules, even where the desktop
		// relay keeps an ingress manager. It passes an untyped nil: a nil
		// *bridge.IngressManager in the interface would not compare equal to
		// nil.
		var ingressRuleReports bridge.IngressRuleReportSource
		if ingressRules != nil {
			ingressRuleReports = ingressRules
		}
		ingressStatusReporter := bridge.NewIngressStatusReporter(statusInterval, identity.NodeID, client, cfg.Bridge.IngressOptedOut(), ingressRuleReports, logger)
		heartbeatFanout.add("ingress status reporter", ingressStatusReporter.SetInterval)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = ingressStatusReporter.Run(ctx)
		}()

		// An opted-out bridge has no user access manager either, and passes
		// an untyped nil for the same reason.
		var userAccessProviders bridge.UserAccessProviderReportSource
		if userAccessMgr != nil {
			userAccessProviders = userAccessMgr
		}
		userAccessStatusReporter := bridge.NewUserAccessStatusReporter(statusInterval, identity.NodeID, client, cfg.Bridge.UserAccessOptedOut(), userAccessProviders, logger)
		heartbeatFanout.add("user access status reporter", userAccessStatusReporter.SetInterval)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = userAccessStatusReporter.Run(ctx)
		}()

		// An opted-out bridge has no site-to-site manager either, and passes
		// an untyped nil for the same reason.
		var siteToSiteTunnels bridge.SiteToSiteTunnelReportSource
		if s2sMgr != nil {
			siteToSiteTunnels = s2sMgr
		}
		siteToSiteStatusReporter := bridge.NewSiteToSiteStatusReporter(statusInterval, identity.NodeID, client, cfg.Bridge.SiteToSiteOptedOut(), siteToSiteTunnels, logger)
		heartbeatFanout.add("site-to-site status reporter", siteToSiteStatusReporter.SetInterval)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = siteToSiteStatusReporter.Run(ctx)
		}()

		// An opted-out bridge has no desktop relay and nothing to bind again:
		// its reporter gets no retryBind and reports opted_out.
		var retryBind func()
		if desktopRelay != nil {
			retryBind = desktopRelay.RetryBind
		}
		desktopRelayStatusReporter := bridge.NewDesktopRelayStatusReporter(statusInterval, identity.NodeID, client, desktopRelayStatus, retryBind, logger)
		heartbeatFanout.add("desktop relay status reporter", desktopRelayStatusReporter.SetInterval)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = desktopRelayStatusReporter.Run(ctx)
		}()
	}

	// 17e. Start the policy status reporter. It sends what the policy
	// dispatch handler records on the Enforcer from a goroutine of its own, so
	// a slow control plane never delays a reconcile cycle: a report on every
	// change of what the node applied, rejected or enforces, and on a tick of
	// the heartbeat's interval only when the drop counters moved or the last
	// send failed. It sends nothing before the first pull and nothing at
	// shutdown, and a control plane without the route ends it until plexd
	// restarts.
	policyStatusReporter := policy.NewStatusReporter(statusInterval, identity.NodeID, client, enforcer, logger)
	heartbeatFanout.add("policy status reporter", policyStatusReporter.SetInterval)
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = policyStatusReporter.Run(ctx)
	}()

	// 17f. Start the round-trip probe. It sends one datagram per heartbeat
	// interval to UDP port 7911 of each peer with a fresh handshake, answers
	// the peers' probes on the same port of the mesh address, and keeps the
	// latest value per peer, which MeshPeerStats hands to the handshake
	// reporter of step 17a. It follows the heartbeat's interval because the
	// report it feeds does. Without the interface there is no mesh address to
	// bind and no peer to probe.
	if wgReady {
		heartbeatFanout.add("round-trip probe", wgMgr.SetRTTProbeInterval)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = wgMgr.RunRTTProbe(ctx, hbCfg.Interval)
		}()
	}

	// 17g. Start the host firewall guard. It runs beside the heartbeat,
	// which carries what it reports. Its start check sweeps the accepts a
	// killed run left and covers the paths steps 5e and 8 handed it; later
	// checks follow changes of its paths, nftables change events and the
	// heartbeat interval. The drain's Close stops it.
	if guard != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = guard.Run(ctx)
		}()
	}

	// 17h. Start the uplink status reporter. It sends the listener's state,
	// as the uplink handler and listener record it, on every change of the
	// state or of the reported addresses and once per heartbeat interval,
	// rescanning the addresses at each tick. A node without
	// uplink.enabled sends only while a pull assigns it the role. At
	// shutdown it sends stopped once a report was accepted.
	uplinkStatusReporter := uplink.NewStatusReporter(statusInterval, identity.NodeID, client, uplinkStatus, uplinkSrv, uplinkLogger)
	heartbeatFanout.add("uplink status reporter", uplinkStatusReporter.SetInterval)
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = uplinkStatusReporter.Run(ctx)
	}()

	// 17i. Start the control-plane path probe. While the client reaches
	// the control plane on a route ranked below the top one, it tries the
	// routes above every minute and at once when a pull changes the
	// uplink Nodes, and returns to the first that works. It dials nothing
	// while the top route is in use.
	wg.Add(1)
	go func() {
		defer wg.Done()
		client.RunPathProbe(ctx)
	}()

	// 17j. Start the agent settings manager's timers and the reporter. The
	// manager rolls back a path change no pull confirmed within
	// agent_settings.trial_timeout, asks for a pull while a trial or the
	// window after a rollback runs, and hands a held list of NTP servers to
	// the time server again, so a port that was freed or taken shows
	// without a pull. The reporter sends the agent settings report from a
	// goroutine of its own, so a slow control plane never delays a pull,
	// and retries a failed send. Both end with ctx.
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = agentSettings.Run(ctx)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = settingsReporter.Run(ctx)
	}()

	// 17k. Report whether this node serves desktop sessions: enabled with the
	// modes current_screen and new_desktop, or opted_out when
	// tunnel.desktop_sessions_enabled or tunnel.enabled is false. The control
	// plane issues no desktop session before it has the report. It is sent
	// once per start, and only by the builds that serve desktop sessions, from
	// a goroutine of its own that resends it after a 5xx or a failed request
	// until the control plane takes or refuses it. It follows no heartbeat
	// interval.
	startDesktopStatusReporter(ctx, &wg, client, identity.NodeID, cfg.Tunnel.DesktopSessionsAllowed(), logger)
	// A node that does not serve desktop sessions ends the new desktops an
	// earlier start kept, from a goroutine of its own that does not wait for
	// the first pull. The session dispatcher runs whatever tunnel.enabled says
	// and sweeps after each pass too, but only once a pull succeeded.
	if !cfg.Tunnel.DesktopSessionsAllowed() {
		sweepKeptDesktops(ctx, &wg, logger)
	}

	// 17l. Start the time server status reporter. It sends the time server's
	// state on every change and once per heartbeat interval while the
	// control plane marks the node as a time server, and nothing otherwise.
	// It sends nothing at shutdown.
	timeServerStatusReporter := timeserver.NewStatusReporter(statusInterval, identity.NodeID, client, timeSrv, logger)
	heartbeatFanout.add("time server status reporter", timeServerStatusReporter.SetInterval)
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = timeServerStatusReporter.Run(ctx)
	}()

	// 18. Start reconciler. The state stored by the last successful pull is
	// applied first, before the first pull, so a node that restarts while
	// the control plane is unreachable comes back with the peers and the
	// policy it last applied; a blackholed control plane would otherwise hold
	// the data plane back for a request timeout.
	wg.Add(1)
	go func() {
		defer wg.Done()
		restoreStoredState(ctx, storedStateDeps{
			store:            stateStore,
			reconciler:       reconciler,
			edgePSKs:         edgePSKs,
			failureDetection: failureDetectionHandler,
			policy:           policyHandler,
			secretInventory:  secretInventoryHandlers,
			logger:           logger.With("component", "statestore"),
		})
		if err := reconciler.Run(ctx, identity.NodeID); err != nil {
			logger.Error("reconciler stopped", "error", err)
		}
		// Nothing restarts this goroutine, so an exit before shutdown leaves the
		// process alive while it no longer converges on the desired state.
		// Readiness has to say so — liveness is a constant by design, so the
		// kubelet would otherwise keep a half-dead node in rotation.
		if healthSrv != nil && ctx.Err() == nil {
			healthSrv.SetSubsystemStopped("reconciler")
		}
	}()

	// Start key-rotation crash recovery.
	wg.Add(1)
	go func() {
		defer wg.Done()
		rotator.RecoverPending(ctx)
	}()

	// 19. Start node API server.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := nodeAPISrv.Start(ctx, identity.NodeID); err != nil {
			logger.Error("node API server stopped", "error", err)
		}
		// Start returns before it serves anything when the on-disk cache fails
		// to load — a truncated file after an unclean reboot, a full disk, a
		// changed permission. The socket and the state-report syncer are then
		// gone for the life of the process, so readiness must stop reporting 200.
		if healthSrv != nil && ctx.Err() == nil {
			healthSrv.SetSubsystemStopped("node-api")
		}
	}()

	// 19a. Start status report publisher. Started after the node API server so
	// its cache and syncer are running before the first publish lands.
	wg.Add(1)
	go func() {
		defer wg.Done()
		statusReports.run(ctx)
	}()

	// 20. Start the hook watchers and the rollout installer. A hooks block the
	// reconciler handed the installer before this point waits in its pending
	// slot, so the first pass runs on it.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := hookWatcher.Watch(ctx); err != nil {
			logger.Error("hook watcher stopped", "error", err)
		}
	}()
	if rolloutWatcher != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := rolloutWatcher.Watch(ctx); err != nil {
				logger.Error("rolled-out hook watcher stopped", "error", err)
			}
		}()
	}
	if rolloutInstaller != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = rolloutInstaller.Run(ctx)
		}()
	}

	// 20a. Start the capability reporter. Its first attempt is the boot manifest,
	// and it retries that until one is accepted. The hook watchers' onChange, the
	// rollout installer, and the PlexdHook inventory notify it of every later
	// change.
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = capabilityReporter.Run(ctx)
	}()

	// 20b. Start the PlexdHook inventory's watch. It takes Notify here rather than
	// at construction because the reporter's build closure needs the inventory
	// first. Outside a cluster it returns at once.
	wg.Add(1)
	go func() {
		defer wg.Done()
		plexdHooks.run(ctx, capabilityReporter.Notify)
	}()

	// 20c. Start the integrity verifier. It checks the binary, the hooks
	// directory and the SSH host key once now and then every verify_interval,
	// reports a divergence once and adopts it as the new baseline. Its first
	// report needs the registered node ID and the host key generated above.
	// It returns at once when integrity.enabled is false.
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = integrityVerifier.Run(ctx, identity.NodeID)
	}()

	// 21. Start metrics manager.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := metricsMgr.Run(ctx); err != nil {
			logger.Error("metrics manager stopped", "error", err)
		}
	}()

	// 22. Start log forwarder.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := logForwarder.Run(ctx); err != nil {
			logger.Error("log forwarder stopped", "error", err)
		}
	}()

	// 22a. Start the policy connection logger's summary loop. Once a minute it
	// logs how many connection lines the rate limit dropped and how many
	// records the firewall's reader lost.
	wg.Add(1)
	go func() {
		defer wg.Done()
		enforcer.ConnLogger().Run(ctx)
	}()

	// 23. Start audit forwarder.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := auditForwarder.Run(ctx); err != nil {
			logger.Error("audit forwarder stopped", "error", err)
		}
	}()

	// 24. Start peer exchange loop.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := exchanger.Run(ctx, identity.NodeID); err != nil {
			logger.Error("peer exchange stopped", "error", err)
		}
	}()

	// 24a. Start endpoint candidate publisher. It runs on its own loop, apart
	// from STUN and peer_exchange: a node whose STUN servers are unreachable
	// still publishes its LAN addresses. A node without the WireGuard
	// interface accepts no tunnel, so it publishes nothing.
	if wgReady && cfg.NAT.LocalCandidatesEnabled() {
		candidatePublisher := nat.NewCandidatePublisher(func() ([]string, int, error) {
			return nat.GatherCandidates(cfg.WireGuard.ListenPort, candidateFilter)
		}, cfg.NAT, logger)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = candidatePublisher.Run(ctx, client, identity.NodeID)
		}()
	}

	// 25. Start tunnel mesh server.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := meshServer.Start(ctx); err != nil {
			logger.Error("mesh server stopped", "error", err)
		}
	}()

	// 25a. Serve the mesh DNS resolver on the sockets step 5a-3 bound. Run
	// returns nil once ctx ends; an error before that means no mesh name is
	// answered for the rest of this run. serveMeshDNS then reverts the link at
	// once instead of leaving the registration to the drain: with a catch-all
	// the stale registration would fail every lookup of the host until the
	// run ends. The drain's own Shutdown still runs and finds nothing to
	// revert.
	if dnsMgr != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			serveMeshDNS(ctx, dnsMgr, logger)
		}()
	}

	// Wait for shutdown signal.
	<-ctx.Done()
	logger.Info("shutting down", "reason", ctx.Err())

	// The mesh DNS registration goes first. The resolver stopped answering
	// when ctx ended, because step 25a's Run closes its sockets then, so until
	// the revert the host sends the mesh zones and the search domain to a port
	// nothing listens on. Going first also reverts while the mesh interface
	// still exists, before WireGuard deletes it. ctx is already done, so the
	// revert gets a fresh, bounded one.
	if dnsMgr != nil {
		dnsCtx, cancelDNS := context.WithTimeout(context.Background(), meshDNSRegistrarTimeout)
		if err := dnsMgr.Shutdown(dnsCtx); err != nil {
			logger.Error("mesh dns shutdown error", "error", err)
		}
		cancelDNS()
	}

	// Graceful drain: stop subsystems in reverse dependency order.
	sseMgr.Shutdown()
	executor.Shutdown(context.Background())

	if err := meshServer.Shutdown(); err != nil {
		logger.Error("mesh server shutdown error", "error", err)
	}
	// The desktop relay closes before the ingress manager, the ACME account
	// and the enforcer go: Close ends its claim on the ingress listener and
	// the order of its certificate while both still serve, and closes every
	// socket and every pinhole it opened while the enforcer can still apply
	// the ruleset without them. It sends no report, and a reconcile cycle
	// that still runs applies nothing to a closed relay. The ingress manager
	// tears down below also where it served the relay alone.
	if desktopRelay != nil {
		if err := desktopRelay.Close(); err != nil {
			logger.Error("desktop relay teardown error", "error", err)
		}
	}
	if ingressMgr != nil {
		if err := ingressMgr.Teardown(); err != nil {
			logger.Error("ingress teardown error", "error", err)
		}
	}
	if userAccessMgr != nil {
		if err := userAccessMgr.Teardown(); err != nil {
			logger.Error("user access teardown error", "error", err)
		}
	}
	if s2sMgr != nil {
		if err := s2sMgr.Teardown(); err != nil {
			logger.Error("site-to-site teardown error", "error", err)
		}
	}
	if acmeMgr != nil {
		if err := acmeMgr.Teardown(); err != nil {
			logger.Error("acme teardown error", "error", err)
		}
	}
	// The area forwarder puts back the forwarding switch it raised before the
	// bridge and the policy go, so the switch drops while the transit rules
	// still decide what passes between peers, and bridge mode's
	// DisableForwarding, which writes 0 without knowing the forwarder, runs
	// after it. A closed forwarder makes no call, so a cycle the reconciler
	// still runs cannot raise the switch again.
	if areaForwarder != nil {
		if err := areaForwarder.Close(); err != nil {
			logger.Error("area forwarding teardown error", "error", err)
		}
	}
	if bridgeMgr != nil {
		if err := bridgeMgr.Teardown(); err != nil {
			logger.Error("bridge teardown error", "error", err)
		}
	}
	// The uplink listener stops for good before the guard closes, so the
	// guard's sweep is the last word on its port: a pull the reconciler
	// still applies serves nothing after Stop.
	uplinkSrv.Stop()
	// The time server closes its sockets for good as well, and the pinholes
	// of their return paths while the enforcer can still apply the ruleset
	// without them. A pull the reconciler still applies puts no list in
	// force after Close, and its mark is still taken and stored.
	timeSrv.Close()
	// The host firewall guard closes after the managers handed their paths
	// back and before the enforcer goes: Close stops Run and sweeps every
	// plexd accept while plexd's own forward chain, which filters what
	// such an accept lets through, still exists.
	if guard != nil {
		if err := guard.Close(); err != nil {
			logger.Error("host firewall teardown error", "error", err)
		}
	}
	if err := enforcer.Teardown(); err != nil {
		logger.Error("policy enforcer teardown error", "error", err)
	}
	// WireGuard last — other subsystems depend on the interface being up.
	// Without a controller there is no interface to delete, and Teardown would
	// dereference the nil newWGController returns off Linux (see up_other.go).
	// The device rules go once the mesh interface is gone. Until then devices
	// may still send into the mesh, behind a vendor client the user access
	// manager did not stop or an interface it could not remove, so a mesh
	// interface that could not be deleted keeps the rules.
	if wgCtrl != nil {
		if err := wgMgr.Teardown(); err != nil {
			logger.Error("wireguard teardown error", "error", err)
		} else if deviceRules != nil {
			if err := deviceRules.Keep(nil); err != nil {
				logger.Error("device rules teardown error", "error", err)
			}
		}
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		// All goroutines exited cleanly.
	case <-time.After(drainTimeout):
		logger.Warn("drain timeout exceeded, forcing exit")
	}

	logger.Info("plexd stopped")
	return nil
}

// meshInterfaceOwned reports whether the interface named name carries meshIP,
// the address the control plane assigned this node. Only the mesh interface
// answers to it, so it tells the device plexd manages — the one this run
// created or the one a previous run left behind — apart from a foreign device
// that happens to carry the configured name.
//
// A name no interface carries is (false, nil): that is the ordinary case the
// caller skips. An error means the interface table itself could not be read,
// which net.InterfaceByName reports the same way as an absent name and callers
// must not: on Linux the table is a netlink dump that answers ENOBUFS on a node
// with a large, churning link table and EMFILE when the process is out of
// descriptors, and neither says the interface is gone.
func meshInterfaceOwned(name, meshIP string) (bool, error) {
	want := net.ParseIP(meshIP)
	if want == nil {
		return false, fmt.Errorf("mesh ip %q is not an address", meshIP)
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return false, fmt.Errorf("list interfaces: %w", err)
	}
	for _, iface := range ifaces {
		if iface.Name != name {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return false, fmt.Errorf("read the addresses of %s: %w", name, err)
		}
		for _, addr := range addrs {
			if ipNet, ok := addr.(*net.IPNet); ok && ipNet.IP.Equal(want) {
				return true, nil
			}
		}
		return false, nil
	}
	return false, nil
}

// meshMTUProbe returns the function the WireGuard manager measures the uplink
// with: one round of padded STUN probes against the STUN servers in force,
// read from servers at the start of each round, so a delivered list reaches
// the next round. It returns nil when nat.enabled is off, which turns the MTU
// probe off; Validate checks the server list only while it is on.
func meshMTUProbe(natCfg nat.Config, servers *nat.ServerList) func(context.Context) (int, error) {
	if !natCfg.Enabled {
		return nil
	}
	return func(ctx context.Context) (int, error) {
		return nat.ProbePathMTU(ctx, servers.Load(), nat.MTUProbeTimeout)
	}
}

// userAccessMeshCIDR returns the Domain mesh CIDR a tailscale user access
// provider advertises as a route: prefix masked to its network. It returns ""
// for a prefix that is not valid, as before the WireGuard manager's Setup
// succeeded, and for one that covers a single address, which the manager
// falls back to when the identity carries no usable domain_mesh_cidr: a route
// to the bridge's own mesh address alone would reach no other node. An empty
// CIDR leaves a tailscale provider down with setup_failed.
func userAccessMeshCIDR(prefix netip.Prefix) string {
	if !prefix.IsValid() || prefix.IsSingleIP() {
		return ""
	}
	return prefix.Masked().String()
}

// removeDeviceRules removes every device rule set an earlier run left, for a
// bridge that applies none. A failure is logged and the start goes on, because
// a rule set that stays opens nothing. A nil fw holds none: the platform has no
// backend, or a Windows bridge serves neither user access nor tunnels.
func removeDeviceRules(fw policy.DeviceFirewall, logger *slog.Logger) {
	if fw == nil {
		return
	}
	if err := fw.KeepDeviceRules(nil); err != nil {
		logger.Error("bridge: user access: remove device rules failed",
			"component", "bridge",
			"error", err,
		)
	}
}

// logPublicIngressOptOut says at start, in one Info line, what a bridge that
// opts out of public ingress with bridge.ingress_enabled: false still opens
// on a public TCP port. With the desktop relay off as well it opens nothing.
// With the relay on it serves no ingress rule, but the relay claims the host
// a pull names on the listener of its TLS port, so the line names that port:
// an operator who turned ingress off learns why the port may open anyway. A
// bridge that serves public ingress logs nothing here.
func logPublicIngressOptOut(logger *slog.Logger, cfg bridge.Config) {
	switch {
	case !cfg.IngressOptedOut():
	case cfg.DesktopRelayOptedOut():
		logger.Info("public ingress: opted out by bridge.ingress_enabled, no public listener is opened",
			"component", "bridge",
		)
	default:
		logger.Info("public ingress: opted out by bridge.ingress_enabled, no ingress rule is served, the desktop relay may open its TLS port",
			"component", "bridge",
			"tls_port", cfg.DesktopRelayTLSPort,
		)
	}
}

// meshDNSListenIP returns the address the mesh resolver listens on: the
// node's own mesh IP, or 127.0.0.1 where the platform's resolver cannot reach
// that IP from the host itself, as on macOS, or where it names its server by
// address alone and plexd's packet filter may stand between, as on Windows
// (meshDNSListensOnLoopback).
func meshDNSListenIP(meshIP netip.Addr, loopback bool) netip.Addr {
	if loopback {
		return netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	return meshIP
}

// revertMeshDNS removes the resolver settings plexd made for the mesh
// interface, for a run that starts no resolver and, where the registration
// outlives a killed run, for a run whose resolver listens. A registration a
// killed run left behind would otherwise keep sending the mesh zones to a port
// nothing listens on, or to a resolver that holds no names yet, which fails
// every mesh name the host looks up. A failure is logged and startup goes on:
// the host resolves every other name either way.
func revertMeshDNS(ctx context.Context, registrar meshdns.Registrar, iface string, logger *slog.Logger) {
	ctx, cancel := context.WithTimeout(ctx, meshDNSRegistrarTimeout)
	defer cancel()
	if err := registrar.Revert(ctx, iface); err != nil {
		logger.Warn("mesh dns revert failed", "interface", iface, "error", err)
	}
}

// serveMeshDNS answers mesh DNS queries until ctx ends. An error from Run
// while ctx is live means the resolver stopped answering for the rest of the
// run, but the registration still sends the mesh zones, and with a catch-all
// every name the host looks up, to a port nothing listens on. serveMeshDNS
// therefore shuts the manager down at once: Shutdown reverts the link and
// closes the manager, so a later pull registers nothing. The revert gets a
// fresh context bounded by meshDNSRegistrarTimeout, as the drain's does,
// because ctx may end while it runs. An error that comes after ctx ended is
// the drain's to handle and is not logged.
func serveMeshDNS(ctx context.Context, mgr *meshdns.Manager, logger *slog.Logger) {
	err := mgr.Run(ctx)
	if err == nil || ctx.Err() != nil {
		return
	}
	logger.Error("mesh dns stopped", "error", err)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), meshDNSRegistrarTimeout)
	defer cancel()
	if err := mgr.Shutdown(shutdownCtx); err != nil {
		logger.Error("mesh dns shutdown error", "error", err)
	}
}

// agentNodeInfo adapts agent identity to actions.NodeInfoProvider. MeshIP
// reads the address plexd uses on every call, so it reports the one a state
// pull moved the node to.
type agentNodeInfo struct {
	nodeID    string
	meshIP    *ownMeshIP
	peerCount int
}

func (a *agentNodeInfo) NodeID() string { return a.nodeID }
func (a *agentNodeInfo) MeshIP() string { return a.meshIP.String() }
func (a *agentNodeInfo) PeerCount() int { return a.peerCount }

// agentHealthProvider adapts agent state to actions.HealthProvider.
type agentHealthProvider struct {
	startTime  time.Time
	wgMgr      *wireguard.Manager
	meshServer *tunnel.MeshServer
}

func (a *agentHealthProvider) TunnelCount() int {
	if a.meshServer != nil {
		return a.meshServer.SessionManager().ActiveCount()
	}
	return 0
}
func (a *agentHealthProvider) ConnectedPeers() int {
	if a.wgMgr != nil {
		return a.wgMgr.PeerIndex().Count()
	}
	return 0
}
func (a *agentHealthProvider) Uptime() time.Duration    { return time.Since(a.startTime) }
func (a *agentHealthProvider) LastHeartbeat() time.Time { return time.Time{} }
func (a *agentHealthProvider) LastReconcile() time.Time { return time.Time{} }

// wgTunnelStatsReader adapts the WireGuard manager to metrics.TunnelStatsReader,
// so the tunnel_health group carries each mesh peer's transfer counters and
// handshake state. It reads the device through Manager.MeshPeerStats, the same
// path the handshake reporter takes, and reports every peer the peer index
// maps, a peer that never completed a handshake included: that peer is the
// one handshake_succeeded 0 exists for.
//
// DECISION: PacketLossPercent is -1, the documented "no measurement" value.
// plexd sends no probes and the device counts no lost packets, so a 0 would
// claim a loss-free link nobody measured.
type wgTunnelStatsReader struct{ mgr *wireguard.Manager }

func (r *wgTunnelStatsReader) ReadTunnelStats(_ context.Context) ([]metrics.TunnelStats, error) {
	peers, err := r.mgr.MeshPeerStats()
	if err != nil {
		return nil, fmt.Errorf("plexd up: tunnel stats: %w", err)
	}
	stats := make([]metrics.TunnelStats, 0, len(peers))
	for _, p := range peers {
		stats = append(stats, metrics.TunnelStats{
			PeerID:             p.NodeID,
			LastHandshakeTime:  p.LastHandshake,
			RxBytes:            p.RxBytes,
			TxBytes:            p.TxBytes,
			HandshakeSucceeded: !p.LastHandshake.IsZero(),
			PacketLossPercent:  -1,
		})
	}
	return stats, nil
}

// agentMeshReconnector adapts the reconciler to actions.MeshReconnector.
type agentMeshReconnector struct {
	reconciler *reconcile.Reconciler
}

func (a *agentMeshReconnector) Reconnect(_ context.Context) error {
	a.reconciler.TriggerReconcile()
	return nil
}

// agentConfigProvider adapts agent config to actions.ConfigProvider.
type agentConfigProvider struct {
	cfg *agent.AgentConfig
}

func (a *agentConfigProvider) DumpConfig() string {
	// proxy_url holds its password inside a URL, under a key no sensitive
	// keyword matches. It is redacted in a copy, because a.cfg is the
	// configuration the agent runs on.
	cfg := *a.cfg
	cfg.API.ProxyURL = api.RedactProxyURL(cfg.API.ProxyURL)
	data, err := yaml.Marshal(&cfg)
	if err != nil {
		return "# error dumping config: " + err.Error()
	}
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		lines[i] = redactSensitiveLine(line)
	}
	return strings.Join(lines, "\n")
}

// sensitiveKeywords are YAML key substrings that trigger value redaction.
var sensitiveKeywords = []string{"secret", "token", "key", "password"}

// redactSensitiveLine replaces the value portion of a YAML line if its key
// contains a sensitive keyword. Lines without a colon or with empty/quoted-empty
// values are returned unchanged.
func redactSensitiveLine(line string) string {
	if !strings.Contains(line, ":") {
		return line
	}
	lower := strings.ToLower(line)
	for _, kw := range sensitiveKeywords {
		if !strings.Contains(lower, kw) {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			return line
		}
		val := strings.TrimSpace(parts[1])
		if val == "" || val == "''" || val == `""` {
			return line
		}
		return parts[0] + ": '[REDACTED]'"
	}
	return line
}

// agentLogProvider adapts the log forwarder's ring buffer to actions.LogProvider.
type agentLogProvider struct {
	ringBuffer *logfwd.RingBuffer
}

func (a *agentLogProvider) RecentLines(n int) []string {
	if a.ringBuffer == nil {
		return nil
	}
	return a.ringBuffer.RecentLines(n)
}

// peerSnapshot implements nodeapi.PeerProvider with a thread-safe cached peer list.
type peerSnapshot struct {
	mu    sync.RWMutex
	peers []nodeapi.PeerStatus
	// mesh is the Domain mesh prefix the dial order checks direct endpoints
	// against, so each peer reports the endpoint the pull gives it without
	// its candidates, as wireguard.ProgrammedEndpoint picks it.
	mesh netip.Prefix
}

func (ps *peerSnapshot) PeerStatuses() []nodeapi.PeerStatus {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	return ps.peers
}

func (ps *peerSnapshot) update(apiPeers []api.SnapshotPeer) {
	statuses := make([]nodeapi.PeerStatus, len(apiPeers))
	for i, p := range apiPeers {
		statuses[i] = nodeapi.PeerStatus{
			ID:        p.NodeID,
			PublicKey: p.PublicKey,
			MeshIP:    p.MeshIP,
		}
		statuses[i].Endpoint, _ = wireguard.ProgrammedEndpoint(p, ps.mesh)
	}
	ps.mu.Lock()
	ps.peers = statuses
	ps.mu.Unlock()
}

// MeshAddr returns the mesh address of the peer nodeID as the last pull
// lists it, unmapped, and an invalid address for a node the pull does not
// list or whose mesh_ip does not parse. Desktop sessions find the mesh
// address of each bridge a relay offer names with it
// (tunnel.DesktopSessionDeps.PeerMeshAddr).
func (ps *peerSnapshot) MeshAddr(nodeID string) netip.Addr {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	for _, p := range ps.peers {
		if p.ID != nodeID {
			continue
		}
		addr, err := netip.ParseAddr(p.MeshIP)
		if err != nil {
			return netip.Addr{}
		}
		return addr.Unmap()
	}
	return netip.Addr{}
}

// desktopRelayWiring is what desktop sessions offer the relayed path with,
// which desktopSessionDeps hands on to tunnel.DesktopSessionDeps where the
// build serves desktop sessions and the node allows them: the fetch of each
// attach's relay offer, the lookup of a bridge's mesh address in the last
// pull, the node's own current mesh address, and the opening of a pinhole
// from the node's mesh socket to a bridge. plexd up fills it in only when
// WireGuard came up; the zero value offers no relayed path.
type desktopRelayWiring struct {
	Relays       tunnel.DesktopRelayFetcher
	PeerMeshAddr func(nodeID string) netip.Addr
	MeshAddr     func() netip.Addr
	OpenPinhole  func(local netip.AddrPort, remote netip.Addr) (close func(), err error)
}

// rotationReconcileTrigger is the reconcile trigger the key rotator fires once a
// rotation committed. It marks every edge PSK stale before it triggers the
// reconcile, so the pull that follows fetches each peer's PSK again: this node's
// rotation reissues its half of every edge key.
type rotationReconcileTrigger struct {
	rt   agent.ReconcileTrigger
	psks *wireguard.EdgePSKs
}

func (t rotationReconcileTrigger) TriggerReconcile() {
	t.psks.InvalidateAll()
	t.rt.TriggerReconcile()
}

// policyStatusSource is the part of *policy.Enforcer that policyView reads.
type policyStatusSource interface {
	Status() policy.Status
}

// policyView implements nodeapi.PolicyProvider over the Enforcer's record, so
// GET /v1/policies and plexd policies show the ruleset that is applied and
// say when it is not the block of the latest pull.
type policyView struct {
	source policyStatusSource
}

// PolicyView builds the node API's view from one Status of the source. The
// block members hold the applied block, and stay empty when no block is
// applied or the applied pull carried policy: null. The view is in sync when
// a block is applied and it is the block of the latest pull: both null, or
// both with the same non-empty fingerprint.
func (v policyView) PolicyView() nodeapi.PolicyView {
	s := v.source.Status()
	view := nodeapi.PolicyView{
		Enforcement: s.Enforcement,
		Applied:     s.HasApplied,
		InSync:      s.HasApplied && samePolicyBlock(s.Applied, s.Received),
	}
	if s.HasApplied && s.Applied != nil {
		view.RevisionID = s.Applied.RevisionID
		view.Fingerprint = s.Applied.Fingerprint
		view.Rules = s.Applied.Rules
		view.Revisions = s.Applied.Revisions
	}
	if s.Received != nil {
		view.Received = &nodeapi.PolicyViewReceived{
			RevisionID:  s.Received.RevisionID,
			Fingerprint: s.Received.Fingerprint,
			Revisions:   s.Received.Revisions,
		}
	}
	if s.Rejected != nil {
		view.Rejected = &nodeapi.PolicyViewRejected{
			RevisionID:  s.Rejected.RevisionID,
			Fingerprint: s.Rejected.Fingerprint,
			Reason:      s.Reason,
			Attempts:    s.Attempts,
		}
	}
	return view
}

// samePolicyBlock reports whether two policy blocks are the same ruleset:
// both nil, or both non-nil with the same fingerprint that is not empty.
func samePolicyBlock(a, b *api.PolicySnapshot) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Fingerprint != "" && a.Fingerprint == b.Fingerprint
}

// logForwarderStatus adapts logfwd.Forwarder to nodeapi.ForwarderStatusProvider.
type logForwarderStatus struct {
	fwd *logfwd.Forwarder
}

func (s *logForwarderStatus) ForwarderStatus() nodeapi.ForwarderStatus {
	enabled, bufSize, srcCount, errCount, lastReport := s.fwd.Status()
	var lastReportStr string
	if !lastReport.IsZero() {
		lastReportStr = lastReport.Format(time.RFC3339)
	}
	return nodeapi.ForwarderStatus{
		Enabled:      enabled,
		BufferSize:   bufSize,
		SourceCount:  srcCount,
		ErrorCount:   errCount,
		LastReportAt: lastReportStr,
	}
}

// auditForwarderStatus adapts auditfwd.Forwarder to nodeapi.ForwarderStatusProvider.
type auditForwarderStatus struct {
	fwd *auditfwd.Forwarder
}

func (s *auditForwarderStatus) ForwarderStatus() nodeapi.ForwarderStatus {
	enabled, bufSize, srcCount, errCount, lastReport := s.fwd.Status()
	var lastReportStr string
	if !lastReport.IsZero() {
		lastReportStr = lastReport.Format(time.RFC3339)
	}
	return nodeapi.ForwarderStatus{
		Enabled:      enabled,
		BufferSize:   bufSize,
		SourceCount:  srcCount,
		ErrorCount:   errCount,
		LastReportAt: lastReportStr,
	}
}

// controlPlaneSessionReporter reports session activity rows to the control
// plane. A tcp session is an opaque TCP forward, so it gets tcp rows: a
// session_started row when the listener is up, a session_active row at most once
// per interval while the tunnel forwards bytes, and a session_ended row carrying
// byte counters and a terminated_by reason on close. An ssh session gets the
// ssh lifecycle rows, a session_started row when it is ready to serve
// connections and a session_ended row carrying the terminated_by reason, and
// one command row before and one after every command it runs. A desktop session
// gets desktop rows: session_started, session_active and a session_ended row
// carrying the terminated_by reason, and in between the rows of its attaches,
// stream_started, stream_ended and session_declined.
//
// Each method names every kind it has a row for. A kind it does not name gets
// no row, rather than the row of another kind.
type controlPlaneSessionReporter struct {
	cp     *api.ControlPlane
	nodeID string
}

// ReportSessionStarted returns the post's error rather than logging it away: a
// tcp row carries the listener endpoint the operator connects to, and an ssh
// row is what the control plane waits for before it asks for a connection, so
// the dispatcher has to know whether it arrived. An ssh or desktop session binds
// no listener, so its row carries no endpoint.
func (r *controlPlaneSessionReporter) ReportSessionStarted(ctx context.Context, entry api.NodeStateSession, listenerEndpoint string) error {
	var req api.SessionActivityRequest
	switch entry.Kind {
	case api.SessionKindSSH:
		req.SSH = &api.SSHActivity{Phase: api.SSHPhaseSessionStarted}
	case api.SessionKindDesktop:
		req.Desktop = &api.DesktopActivity{Phase: api.DesktopPhaseSessionStarted}
	case api.SessionKindTCP:
		req.TCP = &api.TCPActivity{
			Phase:            api.TCPPhaseSessionStarted,
			TargetHost:       entry.Target.TCP.Host,
			TargetPort:       entry.Target.TCP.Port,
			ListenerEndpoint: listenerEndpoint,
		}
	default:
		return fmt.Errorf("plexd up: session kind %q has no session_started row", entry.Kind)
	}
	return r.cp.ReportSessionActivity(ctx, r.nodeID, entry.SessionID, req)
}

// ReportSessionActive posts the session_active row of a tcp or desktop session;
// the control plane counts an ssh session's traffic itself and defines no such
// row for it. The error is returned unchanged, because its answer decides what
// the session's report does next: a 409 that the session is no longer live stops
// it, a 400 is warned about once, and every other failure is retried at the end
// of the interval.
func (r *controlPlaneSessionReporter) ReportSessionActive(ctx context.Context, sessionID, kind string) error {
	var req api.SessionActivityRequest
	switch kind {
	case api.SessionKindDesktop:
		req.Desktop = &api.DesktopActivity{Phase: api.DesktopPhaseSessionActive}
	case api.SessionKindTCP:
		req.TCP = &api.TCPActivity{Phase: api.TCPPhaseSessionActive}
	default:
		return fmt.Errorf("plexd up: session kind %q has no session_active row", kind)
	}
	return r.cp.ReportSessionActivity(ctx, r.nodeID, sessionID, req)
}

// ReportSessionEnded posts the session_ended row of the closed session's kind,
// info.Kind. It logs a failure instead of returning it, because the close that
// caused the row is over and nothing posts the row again.
func (r *controlPlaneSessionReporter) ReportSessionEnded(ctx context.Context, sessionID string, info *tunnel.ClosedSessionInfo, terminatedBy string) {
	bytesIn, bytesOut := info.BytesIn, info.BytesOut
	var req api.SessionActivityRequest
	// What the line of a refused row says and carries beside the reason.
	var refusedMsg string
	var refusedAttrs []any
	switch info.Kind {
	case api.SessionKindSSH:
		req.SSH = &api.SSHActivity{Phase: api.SSHPhaseSessionEnded, TerminatedBy: terminatedBy}
		refusedMsg = "ssh session ended row refused; its terminating reason is recorded only here"
	case api.SessionKindDesktop:
		req.Desktop = &api.DesktopActivity{Phase: api.DesktopPhaseSessionEnded, TerminatedBy: terminatedBy}
		refusedMsg = "desktop session ended row refused; its terminating reason is recorded only here"
	case api.SessionKindTCP:
		req.TCP = &api.TCPActivity{
			Phase:        api.TCPPhaseSessionEnded,
			TargetHost:   info.TargetHost,
			TargetPort:   info.TargetPort,
			BytesIn:      &bytesIn,
			BytesOut:     &bytesOut,
			TerminatedBy: terminatedBy,
		}
		refusedMsg = "tunnel session ended row refused; its counters are recorded only here"
		refusedAttrs = []any{"bytes_in", bytesIn, "bytes_out", bytesOut}
	default:
		slog.Error("session kind has no ended row; the session's end is not reported", "session_id", sessionID, "kind", info.Kind)
		return
	}
	if err := r.cp.ReportSessionActivity(ctx, r.nodeID, sessionID, req); err != nil {
		// A close caused by a drain or a session_revoked event posts its row into
		// a session the control plane already holds as revoked or expired. A
		// control plane since plexsphere/plexsphere#931 records the ending row of
		// such a session once, so this refusal now means the end of this
		// listener is already recorded, or that the control plane predates that
		// change and refuses every row on a dead session. Either way it is not a
		// fault of this node. It is still audit data going missing, and for
		// exactly the sessions an investigation asks about: the row is
		// fire-once, nothing re-posts it, and it is the sole carrier of the
		// terminating reason and, for a tcp session, of the transfer volumes. So
		// the answer is warned about rather than noted, and the row's payload is
		// carried into the line, which is the only place it survives. An ssh or
		// desktop session counts no bytes, so its line carries none.
		if api.IsSessionRevokedOrExpired(err) {
			attrs := append([]any{"session_id", sessionID, "kind", info.Kind}, refusedAttrs...)
			slog.Warn(refusedMsg, append(attrs, "terminated_by", terminatedBy, "error", err)...)
			return
		}
		slog.Error("tunnel session ended report failed", "session_id", sessionID, "error", err)
	}
}

// ReportSSHCommandStarted posts the command row of an exec request before it
// runs. The error is returned: the listener runs the command only once the row
// was accepted.
func (r *controlPlaneSessionReporter) ReportSSHCommandStarted(ctx context.Context, sessionID, command string, startedAt time.Time) error {
	started := startedAt.UTC()
	return r.cp.ReportSessionActivity(ctx, r.nodeID, sessionID, api.SessionActivityRequest{
		SSH: &api.SSHActivity{Command: command, StartedAt: &started},
	})
}

// ReportSSHCommandExited posts the command row of an exec request that exited,
// with its exit code.
func (r *controlPlaneSessionReporter) ReportSSHCommandExited(ctx context.Context, sessionID, command string, exitCode int, startedAt, completedAt time.Time) error {
	started, completed := startedAt.UTC(), completedAt.UTC()
	return r.cp.ReportSessionActivity(ctx, r.nodeID, sessionID, api.SessionActivityRequest{
		SSH: &api.SSHActivity{Command: command, ExitCode: &exitCode, StartedAt: &started, CompletedAt: &completed},
	})
}

// ReportDesktopActivity posts a row of a desktop session's attach: a stream that
// started or ended, or an attach it declined. The error is returned: the session
// logs a row that failed, and never posts it again.
func (r *controlPlaneSessionReporter) ReportDesktopActivity(ctx context.Context, sessionID string, activity api.DesktopActivity) error {
	return r.cp.ReportSessionActivity(ctx, r.nodeID, sessionID, api.SessionActivityRequest{Desktop: &activity})
}

// FetchDesktopRelays fetches the relay offer of a desktop session's attach
// under this node's id, as tunnel.DesktopRelayFetcher asks. The answer holds
// credentials, so the error is returned unlogged and the offer is not logged
// here either: the session decides from the answer whether it asks again.
func (r *controlPlaneSessionReporter) FetchDesktopRelays(ctx context.Context, sessionID string) (*api.DesktopRelayOfferResponse, error) {
	return r.cp.FetchDesktopRelays(ctx, r.nodeID, sessionID)
}

var _ tunnel.DesktopRelayFetcher = (*controlPlaneSessionReporter)(nil)

// controlPlaneSessionConnector opens the connections session_connect events
// ask for, to the control plane, under this node's id.
type controlPlaneSessionConnector struct {
	cp     *api.ControlPlane
	nodeID string
}

func (c *controlPlaneSessionConnector) OpenSessionConnection(ctx context.Context, sessionID, connectionID string) (net.Conn, error) {
	return c.cp.OpenSessionConnection(ctx, c.nodeID, sessionID, connectionID)
}

// buildHeartbeatRequest assembles the v1 heartbeat request. NATSummary is
// an empty non-nil map when NAT discovery has not produced a result yet:
// the contract requires nat_summary as an object, and a nil map marshals
// to null, which the server rejects as malformed. features are the abilities
// the node declares; nil or empty leaves the features member off.
// forwardingBlocked is what the host firewall guard reports as blocked
// (blockedOf); nil or empty leaves the forwarding_blocked member off, so it
// only appears while a path is blocked. platform and path are always set, so
// every heartbeat carries the platform and control_plane_path members.
func buildHeartbeatRequest(checksum, version string, natInfo *nat.DiscoveryResult, features []string, forwardingBlocked []api.ForwardingBlocked, platform api.NodePlatform, path api.ControlPlanePath) api.HeartbeatRequest {
	summary := map[string]any{}
	if natInfo != nil {
		summary["endpoint"] = natInfo.Endpoint
		summary["nat_type"] = natInfo.NATType.Wire()
	}
	return api.HeartbeatRequest{
		ClientNow:         time.Now().UTC(),
		BinaryChecksum:    checksum,
		BinaryVersion:     version,
		NATSummary:        summary,
		Features:          features,
		ForwardingBlocked: forwardingBlocked,
		Platform:          &platform,
		ControlPlanePath:  &path,
	}
}

// blockedOf returns the directions guard reports as blocked, and nil without
// a guard, as off Linux, so the heartbeat never carries the member there.
func blockedOf(guard hostFirewallGuard) []api.ForwardingBlocked {
	if guard == nil {
		return nil
	}
	return guard.Blocked()
}

// signingKeyRotatedHandler returns the SSE handler for signing_key_rotated
// events. It unmarshals the payload into an api.SigningKeyRotation and applies
// it to the verifier. A malformed payload or a rejected rotation is logged and
// returned as an error, leaving the installed keys unchanged.
func signingKeyRotatedHandler(verifier *api.Ed25519Verifier, logger *slog.Logger) api.EventHandler {
	return func(_ context.Context, env api.Envelope) error {
		var rot api.SigningKeyRotation
		if err := json.Unmarshal(env.Payload, &rot); err != nil {
			logger.Error("failed to parse signing_key_rotated payload", "error", err)
			return fmt.Errorf("plexd up: parse signing_key_rotated: %w", err)
		}
		if err := verifier.Rotate(rot); err != nil {
			logger.Error("failed to rotate signing keys", "error", err)
			return fmt.Errorf("plexd up: rotate signing keys: %w", err)
		}
		logger.Info("signing keys rotated via SSE", "key_id", rot.KeyID)
		return nil
	}
}

// signingKeyDispatchHandler returns the dispatch handler that installs the
// signing key every state pull carries and persists it into the identity files,
// so the verifier that checks envelopes and the session tokens of ssh and
// desktop sessions follows the Domain key, and a restart starts from it. A
// null block keeps the installed key. A key the verifier refuses leaves the
// keys as they were and is logged once, and not again until a pull carries a
// different key, since a control plane serving a broken block serves it on
// every pull. A pulled key that differs from the persisted pair is committed
// whether or not it changed the verifier, so a failed commit is retried on the
// next pull.
//
// persisted is the pair the identity files hold at startup. The reconcile
// goroutine is the only caller, one cycle at a time, so the closure's state
// needs no mutex.
func signingKeyDispatchHandler(verifier *api.Ed25519Verifier, dataDir string, persisted api.NodeStateSigningKey, logger *slog.Logger) reconcile.DispatchHandler {
	var lastRejected *api.NodeStateSigningKey
	return func(_ context.Context, desired *api.NodeStateSnapshot) {
		if desired.SigningKey == nil {
			logger.Debug("state pull carried no signing key; keeping the installed one")
			return
		}
		pulled := *desired.SigningKey

		changed, err := verifier.Install(pulled)
		if err != nil {
			if lastRejected == nil || !sameSigningKey(*lastRejected, pulled) {
				logger.Warn("signing key from state pull rejected", "key_id", pulled.KeyID, "error", err)
				lastRejected = &pulled
			}
			return
		}
		lastRejected = nil
		if changed {
			// public_key is the value an operator copies into
			// tunnel.session_signing_public_key for a session helper that pinned
			// the previous key.
			logger.Info("installed signing key from state pull", "key_id", pulled.KeyID, "public_key", pulled.PublicKey)
		}

		if sameSigningKey(pulled, persisted) {
			return
		}
		if err := registration.CommitSigningKey(dataDir, pulled.KeyID, pulled.PublicKey); err != nil {
			logger.Warn("signing key not persisted; retrying on the next pull", "key_id", pulled.KeyID, "error", err)
			return
		}
		persisted = pulled
	}
}

// sameSigningKey reports whether a and b name the same key under the same
// id. Their key_changes do not count: they are how a pull proves the key,
// not the key.
func sameSigningKey(a, b api.NodeStateSigningKey) bool {
	return a.KeyID == b.KeyID && a.PublicKey == b.PublicKey
}

// declaredHooks converts the executor's hook inventory into the manifest's
// declared_hooks entries, re-encoding each checksum from the hex the integrity
// package works in into the base64 the contract carries. Each entry also carries
// what the hook's sidecar declares, as far as withHookMetadata lets it through.
//
// A rolled-out hook's entry carries source rollout and the version installed,
// so the control plane takes that version's published checksum as the hook's
// baseline. Every other entry carries neither: the contract reads an absent
// source as local, so a Node with no rolled-out hook sends the bytes it sent
// before rollouts existed, which a control plane that predates them accepts.
//
// A hook whose checksum is missing or not a SHA-256 digest is dropped with a
// warning rather than sent: the manifest is validated as a whole, so one
// unusable entry would cost the binary version and digest of the entire report.
// The same goes for a name the contract cannot carry. A blank one is refused, and
// JSON turns invalid UTF-8 into U+FFFD, so two such names arrive as a duplicate.
//
// The result is capped at maxDeclaredHooks for the same reason. It keeps the
// first entries of the list it receives, which the hook watcher sorts by name.
func declaredHooks(hooks []api.HookInfo, logger *slog.Logger) []api.DeclaredHook {
	if len(hooks) == 0 {
		return nil
	}
	out := make([]api.DeclaredHook, 0, len(hooks))
	for _, h := range hooks {
		if strings.TrimSpace(h.Name) == "" || !utf8.ValidString(h.Name) {
			logger.Warn("hook omitted from the capability manifest",
				"hook", h.Name, "error", "the name is blank or not valid UTF-8")
			continue
		}
		checksum, err := integrity.WireChecksum(h.Checksum)
		if err != nil {
			logger.Warn("hook omitted from the capability manifest",
				"hook", h.Name, "error", err)
			continue
		}
		entry := withHookMetadata(api.DeclaredHook{Name: h.Name, Checksum: checksum}, h, logger)
		if h.Source == api.HookSourceRollout {
			entry.Source = api.HookSourceRollout
			entry.Version = h.Version
		}
		out = append(out, entry)
	}
	if len(out) == 0 {
		return nil
	}
	if len(out) > maxDeclaredHooks {
		logger.Warn("hooks beyond the capability manifest cap omitted",
			"cap", maxDeclaredHooks, "dropped", len(out)-maxDeclaredHooks)
		out = out[:maxDeclaredHooks]
	}
	return out
}

// withHookMetadata copies what h's sidecar declares onto entry. One field past
// the contract's limits costs the whole manifest, so such a field is left off
// with a warning and the hook keeps the others: the operator still gets a usable
// description when only the timeout is wrong. Parameters go as a whole list,
// because a form with a required parameter missing misleads.
//
// The reporter builds the manifest on every attempt, so a warning repeats on
// every attempt, like the ones in declaredHooks.
func withHookMetadata(entry api.DeclaredHook, h api.HookInfo, logger *slog.Logger) api.DeclaredHook {
	omit := func(field string, err error) {
		logger.Warn("hook metadata omitted from the capability manifest",
			"hook", h.Name, "field", field, "error", err)
	}
	if hookTextValid(h.Description, maxHookTextChars) {
		entry.Description = h.Description
	} else {
		omit("description", fmt.Errorf("more than %d characters or a NUL", maxHookTextChars))
	}
	// A sidecar's "parameters": [] stays nil, so it compares equal to a sidecar
	// without the key and stays off the wire.
	if err := hookParametersError(h.Parameters); err != nil {
		omit("parameters", err)
	} else if len(h.Parameters) > 0 {
		entry.Parameters = h.Parameters
	}
	if seconds, err := hookTimeoutSeconds(h.Timeout); err != nil {
		omit("timeout", err)
	} else {
		entry.TimeoutSeconds = seconds
	}
	if hookTextValid(h.Sandbox, maxHookSandboxChars) {
		entry.SandboxLevel = h.Sandbox
	} else {
		omit("sandbox", fmt.Errorf("more than %d characters or a NUL", maxHookSandboxChars))
	}
	return entry
}

// hookTextValid reports whether s fits a text field of a declared hook: no NUL,
// and at most maxChars runes. This is the control plane's own check.
// encoding/json decodes a sidecar to valid UTF-8, so the rune count here is the
// count there.
func hookTextValid(s string, maxChars int) bool {
	return !strings.ContainsRune(s, 0) && utf8.RuneCountInString(s) <= maxChars
}

// hookParametersError returns what stops params from going on the manifest, or
// nil. Names are compared raw, as the control plane compares them, so "a" and
// " a" are two parameters. Required has no limit.
func hookParametersError(params []api.ActionParam) error {
	if len(params) > maxHookParameters {
		return fmt.Errorf("%d parameters, at most %d are accepted", len(params), maxHookParameters)
	}
	seen := make(map[string]struct{}, len(params))
	for i, p := range params {
		// The position names the parameter here, because the name cannot.
		if strings.TrimSpace(p.Name) == "" {
			return fmt.Errorf("parameter %d of %d has a blank name", i+1, len(params))
		}
		if _, dup := seen[p.Name]; dup {
			return fmt.Errorf("parameter %q is declared twice", p.Name)
		}
		seen[p.Name] = struct{}{}
		for _, text := range []struct{ field, value string }{
			{"name", p.Name},
			{"type", p.Type},
			{"default", p.Default},
			{"description", p.Description},
		} {
			if !hookTextValid(text.value, maxHookTextChars) {
				return fmt.Errorf("parameter %q: %s has more than %d characters or a NUL", p.Name, text.field, maxHookTextChars)
			}
		}
	}
	return nil
}

// hookTimeoutSeconds converts a sidecar's timeout to the contract's whole
// seconds. The parser checks the range, and that comes ahead of the rounding,
// which would overflow near the largest duration. Rounding goes up so that
// "500ms" reports 1 and not 0, which reads as none declared.
func hookTimeoutSeconds(timeout string) (int64, error) {
	d, err := actions.ParseHookTimeout(timeout)
	if err != nil {
		return 0, err
	}
	return int64((d + time.Second - 1) / time.Second), nil
}

// bootHookScanTimeout bounds how long boot waits for the first scan of hooks_dir
// and the rollout directory. The scan hashes every hook, so a hung mount could
// otherwise stop runAgent before heartbeats start, with SIGTERM unable to get
// through.
const bootHookScanTimeout = 10 * time.Second

// hookDirsReloader rescans every directory plexd runs script hooks from:
// hooks_dir, and the rollout directory when its watcher was built. It serves
// the boot scan and POST /v1/hooks/reload. It answers with the executor's
// merged list rather than either watcher's, because that list is what dispatch
// and the manifest use: a rolled-out file is in it only once the installer
// pinned it, and a hand-placed hook shadows a rolled-out one of its name.
type hookDirsReloader struct {
	local *actions.HookWatcher
	// rollout is nil while rolled-out hooks are off.
	rollout  *actions.HookWatcher
	executor *actions.Executor
}

// Reload rescans both directories and returns the executor's hooks. It
// rescans each even when the other fails, so one unreadable directory does not
// keep a hook written into the other from the executor, and returns the
// failures together.
func (r *hookDirsReloader) Reload() ([]api.HookInfo, error) {
	_, localErr := r.local.Reload()
	var rolloutErr error
	if r.rollout != nil {
		_, rolloutErr = r.rollout.Reload()
	}
	if err := errors.Join(localErr, rolloutErr); err != nil {
		return nil, err
	}
	_, hooks := r.executor.Capabilities()
	return hooks, nil
}

// bootHookScan is awaitBootHookScan behind a seam, so a test can hold the scan
// open and see that nothing overtakes it.
var bootHookScan = awaitBootHookScan

// awaitBootHookScan runs scan in its own goroutine and returns when scan returns,
// ctx ends, or timeout passes. Neither a failed scan nor a slow one stops boot: a
// failure is logged and the manifest goes out without hooks, and a scan that
// outlives the wait still reaches the reporter through onChange when it ends.
func awaitBootHookScan(ctx context.Context, scan func() ([]api.HookInfo, error), timeout time.Duration, logger *slog.Logger) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Logged here so a scan that outlives the wait still reports its error.
		if _, err := scan(); err != nil {
			logger.Warn("boot hook scan failed", "error", err)
		}
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-ctx.Done():
	case <-timer.C:
		logger.Warn("boot hook scan timed out; hooks are reported when it finishes", "timeout", timeout)
	}
}

// plexdHookDiscoveryTimeout bounds every PlexdHook list, so an API server that
// does not answer holds the capability manifest back at boot by at most this
// long, and the inventory's later lists cannot stall its watch.
const plexdHookDiscoveryTimeout = 10 * time.Second

// maxDeclaredHooks is the manifest's declared_hooks ceiling. A manifest carrying
// more is refused whole with 400 declared_hooks_too_many.
const maxDeclaredHooks = 128

// The contract's limits on what a declared hook's sidecar declares. A manifest
// past one is refused whole, with 400 declared_hooks_too_many past
// maxHookParameters and 400 declared_hook_invalid past the others. The text
// limits count Unicode code points.
const (
	// maxHookTextChars caps the description, and the name, type, default, and
	// description of each parameter.
	maxHookTextChars = 4096
	// maxHookSandboxChars caps the sandbox level.
	maxHookSandboxChars = 64
	// maxHookParameters caps the parameters of one hook.
	maxHookParameters = 64
)

// maxPlexdHooks is the manifest's plexd_hooks ceiling. A manifest carrying more
// is refused whole with 422 plexd_hooks_too_many.
const maxPlexdHooks = 128

// plexdHookLister lists and watches the PlexdHook resources in one namespace;
// kubernetes.HookLister is the production implementation.
type plexdHookLister interface {
	ListPlexdHooks(ctx context.Context, namespace string) ([]kubernetes.PlexdHook, error)
	WatchPlexdHooks(ctx context.Context, namespace string) (<-chan kubernetes.PlexdHookEvent, error)
}

// newInClusterHookLister adapts kubernetes.NewInClusterHookLister to the
// constructor newPlexdHookInventory takes.
func newInClusterHookLister(env *kubernetes.KubernetesEnvironment) (plexdHookLister, error) {
	lister, err := kubernetes.NewInClusterHookLister(env)
	if err != nil {
		return nil, err
	}
	return lister, nil
}

// discoveredPlexdHooks converts listed PlexdHook resources into the manifest's
// plexd_hooks entries. Like declaredHooks it drops what it cannot report, with a
// warning, because one entry the control plane refuses costs the whole
// manifest.
//
//   - image_digest is what PlexdHookSpec.ImageDigest finds after the last `@` of
//     the image the hook's Job runs. plexd has no registry access to resolve a
//     tag, so a hook whose image is not pinned by a canonical sha256 digest (the
//     busybox:latest default included) is dropped. The runner refuses such a
//     hook through the same method, so the manifest and the runner cannot
//     disagree on which images are pinned.
//   - parameters folds the spec's name/value list into a map; a repeated name
//     keeps the later value. A hook with a NUL in a parameter's name or value is
//     dropped: the control plane stores parameters as jsonb, which cannot hold
//     one, so it would answer every PUT with a 500, and the inventory would keep
//     sending that resource until someone deleted it.
//   - sandbox mirrors the Job, which runs every hook that is not privileged
//     with a read-only root filesystem and all capabilities dropped.
//   - timeout_seconds stays unset: the CRD has no field to fill it from.
//
// Resource names are unique within the one namespace listed, so entries cannot
// collide. They are sorted by name and capped at maxPlexdHooks. Nothing to
// report returns nil, so the key stays off the wire.
func discoveredPlexdHooks(hooks []kubernetes.PlexdHook, logger *slog.Logger) []api.DiscoveredPlexdHook {
	if len(hooks) == 0 {
		return nil
	}
	out := make([]api.DiscoveredPlexdHook, 0, len(hooks))
	for _, h := range hooks {
		image := h.Spec.Image()
		digest, pinned := h.Spec.ImageDigest()
		if !pinned {
			logger.Warn("plexd hook omitted from the capability manifest",
				"hook", h.Name, "image", image, "reason", "image is not pinned by a sha256 digest")
			continue
		}
		if hasNULParameter(h.Spec.Parameters) {
			logger.Warn("plexd hook omitted from the capability manifest",
				"hook", h.Name, "image", image, "reason", "a parameter contains a NUL character")
			continue
		}

		var params map[string]string
		for _, p := range h.Spec.Parameters {
			if params == nil {
				params = make(map[string]string, len(h.Spec.Parameters))
			}
			if _, repeated := params[p.Name]; repeated {
				logger.Warn("plexd hook parameter repeated; the later value is reported",
					"hook", h.Name, "parameter", p.Name)
			}
			params[p.Name] = p.Value
		}

		out = append(out, api.DiscoveredPlexdHook{
			Name:        h.Name,
			ImageDigest: digest,
			Parameters:  params,
			Sandbox:     !h.Spec.Privileged,
		})
	}
	if len(out) == 0 {
		return nil
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if len(out) > maxPlexdHooks {
		logger.Warn("plexd hooks beyond the capability manifest cap omitted",
			"cap", maxPlexdHooks, "dropped", len(out)-maxPlexdHooks)
		out = out[:maxPlexdHooks]
	}
	return out
}

// hasNULParameter reports whether a parameter's name or value holds a NUL
// character.
func hasNULParameter(params []kubernetes.PlexdHookParam) bool {
	for _, p := range params {
		if strings.ContainsRune(p.Name, 0) || strings.ContainsRune(p.Value, 0) {
			return true
		}
	}
	return false
}

// controlPlaneReporter adapts api.ControlPlane to the integrity.ViolationReporter interface.
type controlPlaneReporter struct{ cp *api.ControlPlane }

func (r *controlPlaneReporter) ReportViolations(ctx context.Context, nodeID string, reports []api.IntegrityViolationReport) error {
	return r.cp.ReportIntegrityViolations(ctx, nodeID, api.IntegrityViolationsRequest{Violations: reports})
}

// deliveryModePublisher returns a callback that records the SSE delivery mode in
// a dedicated node-API cache field, so `plexd status` shows which channel is
// currently delivering control-plane state. The mode is held apart from the
// snapshot-owned metadata map, which the authoritative pull reconcile rebuilds
// from scratch on every cycle and would otherwise clobber.
func deliveryModePublisher(cache *nodeapi.StateCache, logger *slog.Logger) func(api.DeliveryMode) {
	return func(mode api.DeliveryMode) {
		cache.SetDeliveryMode(string(mode))
		logger.Info("event delivery mode changed", "mode", mode)
	}
}

// credentialRefusedPublisher returns the heartbeat's credential-refused
// callback, which fans one transition out to the shared client's gate, the
// node-API cache metadata and the health listener's readiness state. healthSrv
// is nil when the health listener is disabled.
//
// The client goes first, so no loop sends a request between the heartbeat's
// decision to park and the gate that stops it. It logs nothing: the heartbeat
// logs the refusal and the recovery itself.
func credentialRefusedPublisher(client *api.ControlPlane, cache *nodeapi.StateCache, healthSrv *health.Server) func(bool) {
	return func(refused bool) {
		client.SetCredentialRefused(refused)
		cache.SetCredentialRefused(refused)
		if healthSrv != nil {
			healthSrv.SetCredentialRefused(refused)
		}
	}
}

// systemCollectors returns the node_resources collector for a platform that
// has a system reader, and nothing for a platform without one. sysReader is
// nil on the latter (see up_other.go), where a collector would dereference it
// on every cycle, so such a node reports agent stats alone.
func systemCollectors(sysReader metrics.SystemReader, logger *slog.Logger) []metrics.Collector {
	if sysReader == nil {
		return nil
	}
	return []metrics.Collector{metrics.NewSystemCollector(sysReader, logger)}
}

// buildMetricsCollectors returns the collectors the metrics manager runs, in
// the order it runs them: the tunnel collector when tunnelReader is non-nil,
// then the node_resources collector when the platform has a system reader (see
// systemCollectors), then the agent stats collector, which every node has.
// tunnelReader is nil when the WireGuard interface did not come up.
//
// DECISION: the tunnel collector runs first. The manager's buffer keeps at
// most 2 × batch_size points (200 by default) and drops the oldest when a
// collect overflows it (metrics.Manager.enforceCapacity). A node collects one
// tunnel point per peer every 15 s, so above 48 peers the buffer trims within
// one 60 s report window. Collected first, the tunnel points are always older
// than the system and agent points of the same cycle, so a trim drops tunnel
// points before it drops the newest node_resources and agent_stats points.
// Keeping the order in this one function is what lets a test pin it.
func buildMetricsCollectors(tunnelReader metrics.TunnelStatsReader, sysReader metrics.SystemReader, startTime time.Time, logger *slog.Logger) []metrics.Collector {
	var collectors []metrics.Collector
	if tunnelReader != nil {
		collectors = append(collectors, metrics.NewTunnelCollector(tunnelReader, logger))
	}
	collectors = append(collectors, systemCollectors(sysReader, logger)...)
	return append(collectors, metrics.NewAgentStatsCollector(startTime, nil, logger))
}

// preflightLocalEndpointTLS builds the TLS settings of each configured local
// endpoint, in the order metrics, log_fwd, audit_fwd, and returns the first
// error prefixed with the section that names the endpoint. The settings are
// discarded: the check exists only to stop the start before registration. An
// endpoint without a URL is skipped because runAgent builds no reporter for it,
// so its CA file is never read.
func preflightLocalEndpointTLS(cfg *agent.AgentConfig, logger *slog.Logger) error {
	endpoints := []struct {
		section  string
		endpoint *api.LocalEndpointConfig
	}{
		{"metrics", &cfg.Metrics.LocalEndpoint},
		{"log_fwd", &cfg.LogFwd.LocalEndpoint},
		{"audit_fwd", &cfg.AuditFwd.LocalEndpoint},
	}
	for _, e := range endpoints {
		if e.endpoint.URL == "" {
			continue
		}
		if _, err := e.endpoint.TLSClientConfig(logger); err != nil {
			return fmt.Errorf("plexd up: %s.local_endpoint: %w", e.section, err)
		}
	}
	return nil
}

// loadMergedConfig parses the config file at path — an absent one is not fatal
// — and merges the CLI flag values and then the PLEXD_* environment overrides
// on top. The returned bool reports whether the file was found. The merged
// result is what the caller validates.
//
// The log level is taken from --log-level, then PLEXD_LOG_LEVEL, then the
// file, and info when none of them names one. --log-level has no default of
// its own, so the file's log_level applies when neither the flag nor the
// variable is set.
func loadMergedConfig(path string) (*agent.AgentConfig, bool, error) {
	cfg, found, err := agent.ParseConfig(path)
	if err != nil {
		return nil, false, err
	}
	if apiURL != "" {
		cfg.API.BaseURL = apiURL
	}
	if mode != "" {
		cfg.Mode = mode
	}
	if level := cmp.Or(logLevel, os.Getenv("PLEXD_LOG_LEVEL")); level != "" {
		cfg.LogLevel = level
		cfg.Explicit.LogLevel = true
	}
	if projectID != "" {
		cfg.Registration.ProjectID = projectID
	}
	if resourceHandle != "" {
		cfg.Registration.ResourceHandle = resourceHandle
	}
	if requestedResourceID != "" {
		cfg.Registration.RequestedResourceID = requestedResourceID
	}
	applyEnvOverrides(cfg)
	return cfg, found, nil
}

// applyEnvOverrides applies PLEXD_* environment variable overrides to the config.
// Environment variables take precedence over the config file but not CLI flags
// (CLI flags are applied separately and may have already overridden values,
// except --api-proxy, which applyAPIEnvOverrides resolves).
func applyEnvOverrides(cfg *agent.AgentConfig) {
	applyAPIEnvOverrides(&cfg.API)
	if v := os.Getenv("PLEXD_BOOTSTRAP_TOKEN_FILE"); v != "" {
		cfg.Registration.TokenFile = v
	}
	if v := os.Getenv("PLEXD_ACTIONS_ENABLED"); v != "" {
		// Parsed rather than compared against "true"/"1": on the file-less path
		// this variable is the only way to turn action execution back on, so a
		// "True" or a "yes" rendered from a values file must not be read as a
		// deliberate disable. An unparseable value leaves the setting alone and
		// says so, like PLEXD_ACTIONS_MAX_CONCURRENT below.
		enabled, err := strconv.ParseBool(v)
		if err != nil {
			slog.Warn("invalid PLEXD_ACTIONS_ENABLED, leaving actions.enabled unchanged", "value", v)
		} else {
			cfg.Actions.Enabled = &enabled
		}
	}
	if v := os.Getenv("PLEXD_ACTIONS_ROLLOUTS_ENABLED"); v != "" {
		// Parsed like PLEXD_ACTIONS_ENABLED rather than compared against one
		// spelling: a "False" or a "0" rendered from a values file is a node
		// owner refusing delivered scripts and must not read as consent, and a
		// "True" must not read as a refusal. An unparseable value leaves the
		// setting alone and says so.
		enabled, err := strconv.ParseBool(v)
		if err != nil {
			slog.Warn("invalid PLEXD_ACTIONS_ROLLOUTS_ENABLED, leaving actions.rollouts_enabled unchanged", "value", v)
		} else {
			cfg.Actions.RolloutsEnabled = &enabled
		}
	}
	if v := os.Getenv("PLEXD_HOOKS_ENABLED"); v != "" {
		// "true" and "1" enable the watcher; any other non-empty value
		// disables it. The pointer makes the result an explicit setting,
		// which defaulting leaves alone.
		watch := v == "true" || v == "1"
		cfg.Integrity.WatchEnabled = &watch
	}
	if v := os.Getenv("PLEXD_HOOKS_DIR"); v != "" {
		cfg.Actions.HooksDir = v
		cfg.Integrity.HooksDir = v
	}
	if v := os.Getenv("PLEXD_ACTIONS_MAX_CONCURRENT"); v != "" {
		if n, err := fmt.Sscanf(v, "%d", &cfg.Actions.MaxConcurrent); n != 1 || err != nil {
			slog.Warn("invalid PLEXD_ACTIONS_MAX_CONCURRENT", "value", v)
		}
	}
	if v := os.Getenv("PLEXD_NODE_API_SOCKET"); v != "" {
		cfg.NodeAPI.SocketPath = v
	}
	if v := os.Getenv("PLEXD_NODE_API_HTTP_ENABLED"); v != "" {
		cfg.NodeAPI.HTTPEnabled = v == "true" || v == "1"
	}
	if v := os.Getenv("PLEXD_NODE_API_HTTP_LISTEN"); v != "" {
		cfg.NodeAPI.HTTPListen = v
	}
	if v := os.Getenv("PLEXD_POLICY_ENABLED"); v != "" {
		// Parsed like PLEXD_ACTIONS_ENABLED rather than compared against
		// "true"/"1": on the file-less path this is the only way to reach the
		// opt-out that keeps a container without CAP_NET_ADMIN from aborting on
		// the pre-flight, so a "True" rendered from a values file must not read
		// as an enable that changes nothing. An unparseable value leaves the
		// deny-by-default posture standing and says so — the safe direction, and
		// the opposite of what a bare == "false" comparison would do to a typo.
		enabled, err := strconv.ParseBool(v)
		if err != nil {
			slog.Warn("invalid PLEXD_POLICY_ENABLED, leaving policy.enabled unchanged", "value", v)
		} else {
			cfg.Policy.Enabled = &enabled
		}
	}
	if v := os.Getenv("PLEXD_HEALTH_ENABLED"); v != "" {
		// Same tri-state parsing, and the same reason to prefer leaving the
		// setting alone: an unparseable value that disabled the listener would
		// unbind the probe target, and the kubelet answers that with a restart
		// loop that tears down the data plane on every pass.
		enabled, err := strconv.ParseBool(v)
		if err != nil {
			slog.Warn("invalid PLEXD_HEALTH_ENABLED, leaving health.enabled unchanged", "value", v)
		} else {
			cfg.Health.Enabled = &enabled
		}
	}
	if v := os.Getenv("PLEXD_HEALTH_LISTEN"); v != "" {
		// Verbatim, like PLEXD_NODE_API_HTTP_LISTEN: an address the kernel
		// refuses surfaces through the bind error in runUp, which names the
		// address and the likely cause, rather than through a second syntax
		// check here that would only restate it earlier.
		cfg.Health.Listen = v
	}
	if v := os.Getenv("PLEXD_DNS_ENABLED"); v != "" {
		// Parsed like PLEXD_POLICY_ENABLED: a "False" rendered from a values
		// file is a node operator opting out of the resolver and its
		// registration, and must not read as consent. An unparseable value
		// leaves the file's setting alone and says so.
		enabled, err := strconv.ParseBool(v)
		if err != nil {
			slog.Warn("invalid PLEXD_DNS_ENABLED, leaving dns.enabled unchanged", "value", v)
		} else {
			cfg.DNS.Enabled = &enabled
		}
	}
	if v := os.Getenv("PLEXD_TIME_SERVER_ENABLED"); v != "" {
		// Parsed like PLEXD_DNS_ENABLED: a "False" rendered from a values
		// file is a host owner who serves no other machine and must not read
		// as consent. An unparseable value leaves the file's setting alone
		// and says so.
		enabled, err := strconv.ParseBool(v)
		if err != nil {
			slog.Warn("invalid PLEXD_TIME_SERVER_ENABLED, leaving time_server.enabled unchanged", "value", v)
		} else {
			cfg.TimeServer.Enabled = &enabled
		}
	}
	if v := os.Getenv("PLEXD_AGENT_SETTINGS_ACCEPT"); v != "" {
		// Parsed like PLEXD_ACTIONS_ENABLED: a "False" rendered from a values
		// file is a host owner refusing delivered settings and must not read
		// as consent. An unparseable value leaves the file's setting alone and
		// says so.
		accept, err := strconv.ParseBool(v)
		if err != nil {
			slog.Warn("invalid PLEXD_AGENT_SETTINGS_ACCEPT, leaving agent_settings.accept unchanged", "value", v)
		} else {
			cfg.AgentSettings.Accept = &accept
		}
	}
	if pins := os.Getenv("PLEXD_AGENT_SETTINGS_PINNED"); strings.TrimSpace(pins) != "" {
		// Read as PLEXD_API_PINNED_KEYS is: the comma-separated entries, each
		// trimmed, replace the file's list. An empty entry stays, so Validate
		// refuses it by its index, and a variable of whitespace alone leaves
		// the file's list.
		cfg.AgentSettings.Pinned = strings.Split(pins, ",")
		for i, pin := range cfg.AgentSettings.Pinned {
			cfg.AgentSettings.Pinned[i] = strings.TrimSpace(pin)
		}
	}
}

// setupLogger builds the process logger. Its handler reads the level from lvl
// for every record, so a level set on lvl later applies without a new logger.
func setupLogger(lvl *slog.LevelVar) *slog.Logger {
	return slog.New(newLogHandler(lvl))
}

// parseLogLevel maps a level name to its slog level. A name outside debug,
// info, warn and error reads as info.
func parseLogLevel(level string) slog.Level {
	switch level {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// newLogHandler builds the handler setupLogger writes through. It is a var so
// the Windows service entry can redirect the daemon's output to the Event Log,
// which is the only sink a process without a console has. The handler must
// read its level from lvl for every record rather than once, so the level
// can change while plexd runs.
var newLogHandler = func(lvl slog.Leveler) slog.Handler {
	return slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl})
}

// imdsBaseURL is the link-local address of the cloud instance metadata service.
const imdsBaseURL = "http://169.254.169.254"

// newRegistrar builds a Registrar and, when use_metadata is enabled, attaches
// the IMDS provider. Without it the metadata sources for the bootstrap token,
// project_id, resource_handle, and requested_resource_id are never consulted.
func newRegistrar(client *api.ControlPlane, cfg registration.Config, logger *slog.Logger) *registration.Registrar {
	registrar := registration.NewRegistrar(client, cfg, logger)
	if cfg.UseMetadata {
		cfg.ApplyDefaults()
		registrar.SetMetadataProvider(registration.NewIMDSProvider(cfg.MetadataTimeout, imdsBaseURL))
	}
	return registrar
}
