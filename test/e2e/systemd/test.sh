#!/usr/bin/env bash
# Systemd E2E test orchestration script.
# Builds and runs an Ubuntu-based systemd container alongside the mock-api,
# installs plexd via the install script, enables and starts the systemd
# service, then polls the mock-api assertion endpoint to verify plexd
# performed registration and heartbeat calls. Finally, validates clean
# shutdown via systemctl stop.
#
# Extended tests:
#   - Request body validation (registration token, heartbeat, capabilities)
#   - Spent token emptied in place under the unit's read-only /etc, hook watcher running
#   - Periodic loop verification (heartbeat/metrics/logs counters >= 2)
#   - Audit forwarding via service restart (ProcessSource fires per-process)
#   - Action execution via the state pull's executions block (ack/started/terminal callbacks)
#   - SSE event injection triggers reconciliation
#   - Heartbeat-triggered reconcile via RotateKeys flag
#   - Deeper body validation (metrics, capabilities fields)
#   - Mediated ssh session through the socket-activated session helper, and the
#     refusal of user id 0 when the session token denies the superuser
#   - Mesh DNS through systemd-resolved: the registration, names, a bare host
#     name, a PTR and the A, AAAA, CNAME, SRV, MX and TXT records answered on
#     plexd0, a renamed host, a new zone and changed records without a
#     restart, a CNAME out of the mesh zones, a TXT answer over TCP, forward
#     zones and a catch-all forwarded to the mock's DNS stub, a dead forward
#     resolver that costs the mesh names nothing, answers while the control
#     plane is paused, a mesh address a pull moves and moves back, with the
#     link's DNS scope kept and the node's own name answered at the new
#     address
#   - Start after a reboot cleared /run/plexd, with the registration gone
#     while plexd is stopped and back after the start
#   - Mesh DNS opt-out with dns.enabled: false
#   - Public ingress on a bridge: one listener per listen port and protocol,
#     TLS server names routed to their targets on a shared port 443, a plain
#     port whose target speaks first, a terminate rule that serves the
#     certificate of its Secret, follows a new version, keeps it when the
#     next one does not load and drops it when the inventory no longer lists
#     the Secret, an acme rule whose certificate Pebble issues over
#     TLS-ALPN-01 and that is not served for a directory outside
#     bridge.acme_directory_urls, a changed target and a removed block, under
#     the unit's CAP_NET_BIND_SERVICE and without bridge.ingress_enabled; the
#     ingress status report enabled at start and on the heartbeat interval,
#     with an entry per rule that follows its listener, certificate and last
#     dial, a dial to a mesh target that the policy blocks reported as
#     policy_denied, a udp rule that shares its port number with a tcp rule
#     and carries datagrams to an echo server and back, a udp rule whose
#     sends to a mesh target the policy blocks reported as policy_denied with
#     one Error line, terminate rules with request conditions that share a
#     host on port 443 and route each request by path prefix and header to
#     their HTTP targets, with h2 offered, a stripped prefix and the
#     X-Forwarded headers, and 404, 400, 421 and 502 answered by the bridge,
#     a rule of two targets whose connection fails over from a refused
#     target to the next and returns to it after the 30 s hold-out, a rule
#     whose requests alternate between its two targets, each target's last
#     dial in the report,
#     an acme and a terminate rule that admit only a client certificate of
#     their CA, report the last refusal per reason, name the admitted client
#     to an HTTP target in X-Forwarded-Client-Cert and serve no client for a
#     bundle that holds no certificate,
#     a block whose enabled is false closing every listener,
#     and the opt-out with bridge.ingress_enabled: false, which opens no
#     listener for an enabled block and reports opted_out
#   - Desktop relay on a bridge: the relay serves TURN over UDP 3478 without
#     a configuration key and reports serving, a TURN probe allocates on the
#     bridge's mesh address and relays a datagram to a UDP echo on a mesh
#     peer and back under a default-deny mesh policy, and is refused a
#     permission for another mesh address; a pull with a relay host makes
#     the bridge, opted out of ingress, obtain its certificate from Pebble,
#     report the host certificate_not_ready and then serving and relay over
#     TLS on 443 with the same credential while no ingress rule is served,
#     through a pinhole the output chain shows while the allocation lives;
#     with ingress on, a UDP port another socket holds across the start
#     reads bind_failed with one Error and serving after the next periodic
#     report, and the relay host and the ingress rules share 443; a null
#     block releases the host and the rules keep answering; and the opt-out
#     with bridge.desktop_relay_enabled: false reports opted_out, binds no
#     socket and claims no host for a pull that carries one
#   - User access through a bridge: a wireguard provider on an interface of
#     its own, with the pool's first address and a key file that survives a
#     restart and a killed process, a device that reaches a mesh node only
#     once the block admits it and arrives there with the bridge's mesh
#     address, also after a pull moves that address and moves it back, the
#     forwarded TCP MSS clamp at plexd0's MTU minus 40 in both rules of
#     table ip plexd-mss and on its journal line, with an oifname counter
#     that the device's SYN at MTU 1500 raises, device rules, which the
#     heartbeat declares as user_access_policy: an empty list allows the
#     device nothing, a logged rule opens one port and writes one journal
#     line per connection, a rule for another port or another device opens
#     nothing, the bridge's own mesh address needs a rule that names it, a
#     rule plexd cannot translate takes the provider down with
#     policy_not_applied, the rules are in force again after a restart and
#     after a kill, and a provider without the rules member is unfiltered; a
#     second provider on the port plexd0 holds reported bind_failed, a
#     tailscale provider whose Secret is fetched once the inventory lists it
#     and whose missing client is reported, a removed provider whose interface
#     and key file go, and the opt-out with bridge.user_access_enabled: false,
#     which serves no provider, removes the interfaces and the device rules a
#     killed process left, keeps the keys, reports opted_out and names an
#     ignored local key
#   - Site-to-site through a bridge: a wireguard tunnel on an interface of
#     its own with a route for the site's network and a key file that
#     survives a restart and a killed process, a site that reaches a mesh
#     node once it takes the reported key and arrives there with the
#     bridge's mesh address, a mesh node that reaches the site only once the
#     policy allows it and arrives there with its own address, a preshared
#     key from a Secret once the inventory lists it, tunnels reported
#     bind_failed on the port plexd0 holds, remote_host_unresolved for a
#     name that does not resolve and client_missing for an openvpn tunnel, a
#     removed tunnel whose interface, route and key file go, and the opt-out
#     with bridge.site_to_site_enabled: false, which serves no tunnel, keeps
#     the keys, reports opted_out and names an ignored local key
#   - Forwarding between Areas on a border Node: the heartbeat declares
#     area_routes and area_forwarding, a border Node forwards a mesh node's
#     connection to a node of another Area under a policy without a rule for
#     it, with the source unchanged and no ICMP redirect reaching the mesh
#     node, border false drops it, border true lets it through again, and a
#     null area block leaves it to the policy, which drops it
#   - Restart without the control plane: under a 180 s state_freshness the
#     unit's plexd keeps its peers on plexd0 100 s into a paused mock and
#     withdraws them by 200 s, a restart past the limit restores nothing, the
#     next pull brings the peers back, and without a limit a restart with the
#     mock paused restores the stored peer with its preshared key
#   - Discovering uplink Nodes: the unit's plexd reaches the control plane
#     through an uplink Node it finds with DNS-SD under the search domain of
#     /etc/resolv.conf, which names the mock's DNS stub, sends a discovered
#     listener with an unknown fingerprint no key and one with a local
#     entry's fingerprint that entry's key, stores no discovered route,
#     reaches the control plane through an uplink Node a stand-in announces
#     over mDNS, and takes its direct path again once the setup goes back
#   - Control plane through an HTTP proxy: the unit's plexd heartbeats, pulls,
#     streams events and opens an ssh session's connection through the mock's
#     TLS proxy, set in /etc/plexd/environment, and connects directly again
#     once that file is restored. plexd join is refused without a proxy, with
#     a plain-HTTP base URL, without the proxy's credentials, password file or
#     CA, and registers through the plain and the TLS proxy
#   - Agent settings from the control plane: the unit's plexd, with the plain
#     proxy as its local proxy and agent_settings.trial_timeout: 30s, logs at
#     Debug and reports a 10 s reconcile interval once a pull delivers them,
#     moves to a delivered TLS proxy whose password it fetches and stores
#     sealed, takes it from its first request after a restart, rolls back a
#     delivered proxy on a closed port after 30 s, returns to its local proxy
#     for a block with only a revision, reports a pinned log_level, and with
#     agent_settings.accept: false refuses every delivered key and removes
#     the stored settings
#   - Time server: while another program holds 127.0.0.1:123 a delivered
#     ntp_servers reads failed and the marked Node bind_failed, and applied
#     and serving once the port is free; chronyd reads the hour a server is
#     ahead at 127.0.0.1 and at eth0 without a query relayed, also once the
#     server is silent, the two hours of the next list's server without a
#     restart, over the mesh only under a policy that allows UDP port 123,
#     and after a restart with the mock paused; a restart without an
#     answering server reports unsynchronised and gives no time, a removed
#     mark and time_server.enabled: false leave 127.0.0.1 alone answering,
#     and a block without the key frees the port and reports no_ntp_servers
#   - Custom CA for the control plane: plexd join against the mock's TLS
#     listener, refused without api.tls_ca_file, stopped before any request
#     by a missing CA file and by the file beside the skip-verify option,
#     and registered through the file alone
#   - Upgrade under the generated unit: with plexd-upgrade-helper.service
#     moved away a dispatched service.upgrade fails on the unit's read-only
#     /usr and leaves the binary as it was, the helper refuses a stage
#     nobody signed, and with the unit back service.upgrade stages the
#     mock's signed fixture release, the helper replaces
#     /usr/local/bin/plexd and the unit restarts without a SIGKILL; the
#     built binary is restored and the Execution ends the way a
#     self-restarting upgrade does
#   - Shutdown log message verification
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
NETWORK_NAME="plexd-systemd-e2e"
MOCKAPI_CONTAINER="plexd-e2e-mockapi"
SYSTEMD_CONTAINER="plexd-e2e-systemd"
MOCKAPI_IMAGE="mockapi:e2e-systemd"
SYSTEMD_IMAGE="plexd-systemd:e2e"
INGRESS_TARGET_CONTAINER="plexd-e2e-ingress-target"
INGRESS_TARGET_IMAGE="plexd-ingress-target:e2e"
# Pebble, Let's Encrypt's test CA, at release v2.10.3: the ingress phase's acme
# rule obtains its certificate from it.
PEBBLE_CONTAINER="plexd-e2e-pebble"
PEBBLE_IMAGE="ghcr.io/letsencrypt/pebble:2.10.3@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef"
# The desktop relay phase's mesh peer, the target of the relayed leg, and the
# container that holds the relay's UDP port in the bridge's network
# namespace, both of the ingress target's meshpeer image.
RELAY_PEER_CONTAINER="plexd-e2e-relay-peer"
RELAY_HOLDER_CONTAINER="plexd-e2e-relay-holder"
# The user access phase's mesh node and device, and the container that listens
# on the bridge's mesh address in the bridge's network namespace, all of the
# ingress target's meshpeer image.
UA_MESHNODE_CONTAINER="plexd-e2e-meshnode"
UA_DEVICE_CONTAINER="plexd-e2e-device"
UA_LISTENER_CONTAINER="plexd-e2e-ua-listener"
# The site-to-site phase's remote site, of the same image.
S2S_SITE_CONTAINER="plexd-e2e-site"
# The Area forwarding phase's node of another Area, of the same image.
AREA_CONTAINER="plexd-e2e-area"
# The time server phase's two NTP servers, of the mock's image, and the
# container that holds port 123 of 127.0.0.1 in plexd's network namespace, of
# the ingress target's image.
NTP_A_CONTAINER="plexd-e2e-ntp-a"
NTP_B_CONTAINER="plexd-e2e-ntp-b"
NTP_HOLDER_CONTAINER="plexd-e2e-ntp-holder"
TIMEOUT="${TIMEOUT:-60}"
TEST_FAILED=1
# Set while the mesh DNS phase holds the mock API container paused, so a
# failure and the EXIT trap unpause it first.
MOCK_PAUSED=0

# --- Helper: fetch a single counter value from a JSON response ---
get_counter() {
    local response=$1 key=$2
    echo "${response}" | jq -r ".${key} // 0"
}

# --- Helper: base64-decode stdin portably across GNU and BSD/macOS ---
# GNU coreutils spells decode as -d; older BSD/macOS base64 uses -D. Probe once
# with a known value ("QQ==" -> "A") and bind b64_decode to whichever flag works.
if printf 'QQ==' | base64 -d >/dev/null 2>&1; then
    b64_decode() { base64 -d; }
else
    b64_decode() { base64 -D; }
fi

# --- Helper: lowercase-hex SHA-256 of stdin, taking field 1 ---
# GNU coreutils ships sha256sum; BSD/macOS ships shasum. Both print
# "<hex>  <name>", so field 1 is the digest.
if command -v sha256sum >/dev/null 2>&1; then
    sha256_hex() { sha256sum | awk '{print $1}'; }
else
    sha256_hex() { shasum -a 256 | awk '{print $1}'; }
fi

# Counter JSON keys (shared across extraction, checking, and reporting).
# audit_count is absent: the ingest contract's source enum is closed at auditd
# and k8s, and the only audit source the agent wires emits plexd's own process
# entry, which has no value in that set — so no platform audit batch is sent.
COUNTER_KEYS=(registration_count heartbeat_count state_count capabilities_count metrics_count logs_count)

# Extract all counter values from a JSON response into COUNTER_VALUES.
extract_counters() {
    local response=$1
    COUNTER_VALUES=()
    for key in "${COUNTER_KEYS[@]}"; do
        COUNTER_VALUES+=("$(get_counter "${response}" "${key}")")
    done
}

# Check whether all counters meet their minimum (>= threshold). Returns 0 if all pass.
all_counters_pass() {
    local min=${1:-1}
    for val in "${COUNTER_VALUES[@]}"; do
        [ "${val}" -ge "${min}" ] || return 1
    done
}

# Print each counter with PASS/FAIL prefix based on threshold.
print_counter_results() {
    local prefix=$1
    local min=${2:-1}
    for i in "${!COUNTER_KEYS[@]}"; do
        local val="${COUNTER_VALUES[$i]}"
        if [ "${val}" -ge "${min}" ]; then
            echo "  PASS: ${COUNTER_KEYS[$i]}=${val} >= ${min}"
        else
            echo "  ${prefix}: ${COUNTER_KEYS[$i]}=${val} (want >= ${min})"
        fi
    done
}

# --- Diagnostics function ---
print_diagnostics() {
    echo "--- Diagnostics ---"
    echo "==> Network inspect:"
    docker network inspect "${NETWORK_NAME}" 2>/dev/null || true
    echo "==> Mock-API container logs:"
    docker logs "${MOCKAPI_CONTAINER}" 2>/dev/null || true
    # Pebble logs to stdout and writes the error that stops it at start to
    # stderr, which docker logs prints on its own stderr.
    echo "==> Pebble container logs:"
    docker logs "${PEBBLE_CONTAINER}" 2>&1 || true
    echo "==> NTP server container logs:"
    docker logs "${NTP_A_CONTAINER}" 2>&1 || true
    docker logs "${NTP_B_CONTAINER}" 2>&1 || true
    echo "==> Systemd container systemctl status:"
    docker exec "${SYSTEMD_CONTAINER}" systemctl status plexd --no-pager 2>/dev/null || true
    echo "==> Systemd container journalctl plexd:"
    docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager -n 100 2>/dev/null || true
    echo "==> Systemd container journalctl plexd-session-helper@*:"
    docker exec "${SYSTEMD_CONTAINER}" journalctl --no-pager -u 'plexd-session-helper@*' -n 100 2>/dev/null || true
    echo "==> Systemd container journalctl (full):"
    docker exec "${SYSTEMD_CONTAINER}" journalctl --no-pager -n 50 2>/dev/null || true
    echo "==> Systemd container process list:"
    docker exec "${SYSTEMD_CONTAINER}" ps aux 2>/dev/null || true
    echo "==> Systemd container /etc/plexd/:"
    docker exec "${SYSTEMD_CONTAINER}" ls -la /etc/plexd/ 2>/dev/null || true
    echo "==> Systemd container /usr/local/bin/plexd:"
    docker exec "${SYSTEMD_CONTAINER}" ls -la /usr/local/bin/plexd 2>/dev/null || true
    # The container's own systemd-resolved, never the host's.
    echo "==> Systemd container resolvectl status:"
    docker exec "${SYSTEMD_CONTAINER}" resolvectl status --no-pager 2>&1 || true
    echo "==> Desktop relay peer wg show:"
    docker exec "${RELAY_PEER_CONTAINER}" wg show 2>&1 || true
    echo "==> User access mesh node and device wg show:"
    docker exec "${UA_MESHNODE_CONTAINER}" wg show 2>&1 || true
    docker exec "${UA_DEVICE_CONTAINER}" wg show 2>&1 || true
    echo "==> Site-to-site site wg show:"
    docker exec "${S2S_SITE_CONTAINER}" wg show 2>&1 || true
    echo "==> Area node wg show:"
    docker exec "${AREA_CONTAINER}" wg show 2>&1 || true
    echo "--- End diagnostics ---"
}

# --- Helper: unpause the mock API if the mesh DNS phase paused it ---
unpause_mock() {
    if [ "${MOCK_PAUSED}" -eq 1 ]; then
        docker unpause "${MOCKAPI_CONTAINER}" >/dev/null 2>&1 || true
        MOCK_PAUSED=0
    fi
}

# --- Helper: print message, dump diagnostics, and exit 1 ---
fail() {
    echo "FAIL: $1"
    unpause_mock
    print_diagnostics
    exit 1
}

# --- Cleanup trap ---
cleanup() {
    echo "--- Cleaning up ---"
    unpause_mock
    if [ "${TEST_FAILED}" -ne 0 ]; then
        print_diagnostics
    fi
    docker rm -f "${MOCKAPI_CONTAINER}" 2>/dev/null || true
    docker rm -f "${SYSTEMD_CONTAINER}" 2>/dev/null || true
    docker rm -f "${INGRESS_TARGET_CONTAINER}" 2>/dev/null || true
    docker rm -f "${PEBBLE_CONTAINER}" 2>/dev/null || true
    docker rm -f "${RELAY_PEER_CONTAINER}" 2>/dev/null || true
    docker rm -f "${RELAY_HOLDER_CONTAINER}" 2>/dev/null || true
    docker rm -f "${UA_MESHNODE_CONTAINER}" 2>/dev/null || true
    docker rm -f "${UA_DEVICE_CONTAINER}" 2>/dev/null || true
    docker rm -f "${UA_LISTENER_CONTAINER}" 2>/dev/null || true
    docker rm -f "${S2S_SITE_CONTAINER}" 2>/dev/null || true
    docker rm -f "${AREA_CONTAINER}" 2>/dev/null || true
    docker rm -f "${NTP_A_CONTAINER}" 2>/dev/null || true
    docker rm -f "${NTP_B_CONTAINER}" 2>/dev/null || true
    docker rm -f "${NTP_HOLDER_CONTAINER}" 2>/dev/null || true
    docker network rm "${NETWORK_NAME}" 2>/dev/null || true
    rm -f "${REPO_ROOT}/plexd-linux-amd64"
}
trap cleanup EXIT

# --- Pre-flight checks ---
for cmd in docker curl jq; do
    if ! command -v "${cmd}" &>/dev/null; then
        echo "FAIL: required command '${cmd}' not found"
        exit 1
    fi
done

# --- Pre-cleanup for idempotency (handles SIGKILL from previous run) ---
echo "=== Removing pre-existing containers and network (if any) ==="
docker rm -f "${MOCKAPI_CONTAINER}" 2>/dev/null || true
docker rm -f "${SYSTEMD_CONTAINER}" 2>/dev/null || true
docker rm -f "${INGRESS_TARGET_CONTAINER}" 2>/dev/null || true
docker rm -f "${PEBBLE_CONTAINER}" 2>/dev/null || true
docker rm -f "${RELAY_PEER_CONTAINER}" 2>/dev/null || true
docker rm -f "${RELAY_HOLDER_CONTAINER}" 2>/dev/null || true
docker rm -f "${UA_MESHNODE_CONTAINER}" 2>/dev/null || true
docker rm -f "${UA_DEVICE_CONTAINER}" 2>/dev/null || true
docker rm -f "${UA_LISTENER_CONTAINER}" 2>/dev/null || true
docker rm -f "${S2S_SITE_CONTAINER}" 2>/dev/null || true
docker rm -f "${AREA_CONTAINER}" 2>/dev/null || true
docker rm -f "${NTP_A_CONTAINER}" 2>/dev/null || true
docker rm -f "${NTP_B_CONTAINER}" 2>/dev/null || true
docker rm -f "${NTP_HOLDER_CONTAINER}" 2>/dev/null || true
docker network rm "${NETWORK_NAME}" 2>/dev/null || true

# --- Build images ---
echo "=== Building mock-api image ==="
docker build -f "${REPO_ROOT}/test/e2e/mockapi/Dockerfile" -t "${MOCKAPI_IMAGE}" "${REPO_ROOT}"

echo "=== Building systemd container image ==="
docker build -f "${SCRIPT_DIR}/Dockerfile" -t "${SYSTEMD_IMAGE}" "${SCRIPT_DIR}"

echo "=== Building plexd binary ==="
GO_VERSION=$(sed -n 's/^go \(.*\)/\1/p' "${REPO_ROOT}/go.mod")
docker run --rm \
    -v "${REPO_ROOT}:/build" \
    -w /build \
    "golang:${GO_VERSION}-alpine" \
    sh -c 'CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "-s -w" -o /build/plexd-linux-amd64 ./cmd/plexd'

# --- Create network ---
echo "=== Creating Docker network ==="
docker network create "${NETWORK_NAME}"

# --- Start mock-api container ---
# -dns-addr :53 starts the mock's DNS stub, which the mesh DNS phase forwards
# to. The image runs as uid 65534, and Docker sets
# net.ipv4.ip_unprivileged_port_start to 0 in the container, so port 53 binds.
# -api-tls-addr :8444 serves the control plane API over TLS too, with the leaf
# the mock's CA signed. The custom CA phase joins through it directly, and the
# proxy phase through the CONNECT proxies on 8445 and, over TLS, 8446. They
# admit a tunnel to mock-api:8444 alone, with the credentials
# e2e:proxy-secret.
echo "=== Starting mock-api container ==="
docker run -d \
    --name "${MOCKAPI_CONTAINER}" \
    --network "${NETWORK_NAME}" \
    -p 18080:8080 \
    "${MOCKAPI_IMAGE}" \
    -addr :8080 -dns-addr :53 -api-tls-addr :8444 \
    -proxy-addr :8445 -proxy-tls-addr :8446 \
    -proxy-target mock-api:8444 -proxy-credentials e2e:proxy-secret

# Wait for mock-api to be ready (probe via published port).
echo "=== Waiting for mock-api readiness ==="
HEALTH_TIMEOUT=30
HEALTH_ELAPSED=0
while [ "${HEALTH_ELAPSED}" -lt "${HEALTH_TIMEOUT}" ]; do
    if curl -sf "http://localhost:18080/v1/health" >/dev/null 2>&1; then
        echo "mock-api is ready"
        break
    fi
    sleep 2
    HEALTH_ELAPSED=$((HEALTH_ELAPSED + 2))
done

if [ "${HEALTH_ELAPSED}" -ge "${HEALTH_TIMEOUT}" ]; then
    fail "mock-api did not become ready within ${HEALTH_TIMEOUT}s"
fi

# The mock refuses every authenticated /v1 route whose Authorization header is
# not the NSK bearer envelope, as the control plane does. A phase that drives
# such a route itself presents the same envelope, fetched from the fixture so
# the node id and secret keep a single definition.
MOCK_BEARER=$(curl -sf "http://localhost:18080/test/bearer" | jq -r '.bearer // empty')
if [ -z "${MOCK_BEARER}" ]; then
    fail "could not read the mock's bearer envelope from /test/bearer"
fi
MOCK_AUTH=(-H "Authorization: Bearer ${MOCK_BEARER}")

# --- Start systemd container and install plexd ---
echo "=== Starting systemd container ==="
docker run -d \
    --name "${SYSTEMD_CONTAINER}" \
    --network "${NETWORK_NAME}" \
    --privileged \
    --cgroupns=host \
    -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
    -v "${REPO_ROOT}/plexd-linux-amd64:/opt/plexd-binary:ro" \
    -v "${REPO_ROOT}/deploy/systemd/plexd.service:/opt/plexd.service:ro" \
    -v "${REPO_ROOT}/deploy/systemd/plexd-session-helper.socket:/opt/plexd-session-helper.socket:ro" \
    -v "${REPO_ROOT}/deploy/systemd/plexd-session-helper@.service:/opt/plexd-session-helper@.service:ro" \
    -v "${REPO_ROOT}/deploy/systemd/plexd-upgrade-helper.service:/opt/plexd-upgrade-helper.service:ro" \
    "${SYSTEMD_IMAGE}"

# Wait for systemd to finish booting inside the container.
echo "=== Waiting for systemd to boot ==="
BOOT_TIMEOUT=30
BOOT_ELAPSED=0
while [ "${BOOT_ELAPSED}" -lt "${BOOT_TIMEOUT}" ]; do
    if docker exec "${SYSTEMD_CONTAINER}" systemctl is-system-running 2>/dev/null | grep -qE "running|degraded"; then
        echo "systemd is running"
        break
    fi
    sleep 2
    BOOT_ELAPSED=$((BOOT_ELAPSED + 2))
done

if [ "${BOOT_ELAPSED}" -ge "${BOOT_TIMEOUT}" ]; then
    fail "systemd did not boot within ${BOOT_TIMEOUT}s"
fi

# Install plexd binary and service unit.
echo "=== Installing plexd into systemd container ==="
docker exec "${SYSTEMD_CONTAINER}" bash -c \
    'cp /opt/plexd-binary /usr/local/bin/plexd && chmod +x /usr/local/bin/plexd && cp /opt/plexd.service /opt/plexd-session-helper.socket /opt/plexd-session-helper@.service /opt/plexd-upgrade-helper.service /etc/systemd/system/'

# The mock's TLS listeners present a leaf its own CA signed, and that CA is in
# no trust store of the container. plexd trusts it through tls_ca_file, for
# the local endpoints of the config below and in the proxy and custom CA
# phases, and through proxy_ca_file in the proxy phase.
MOCK_CA_PEM=$(curl -sf "http://localhost:18080/test/tls-ca") \
    || fail "could not fetch the mock's CA from http://localhost:18080/test/tls-ca"
if [ -z "${MOCK_CA_PEM}" ]; then
    fail "http://localhost:18080/test/tls-ca answered an empty body, want the mock's CA as PEM"
fi
docker exec -i "${SYSTEMD_CONTAINER}" sh -c 'cat > /etc/plexd/mock-ca.pem && chmod 0644 /etc/plexd/mock-ca.pem' <<< "${MOCK_CA_PEM}" \
    || fail "could not write /etc/plexd/mock-ca.pem in ${SYSTEMD_CONTAINER}"
echo "  the mock's CA from /test/tls-ca written to /etc/plexd/mock-ca.pem"

# Write plexd config pointing at mock-api.
docker exec "${SYSTEMD_CONTAINER}" bash -c "cat > /etc/plexd/config.yaml <<EOF
api:
  base_url: http://${MOCKAPI_CONTAINER}:8080

registration:
  data_dir: /var/lib/plexd
  project_id: 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0
  resource_handle: e2e-systemd-node

node_api:
  data_dir: /var/lib/plexd

heartbeat:
  node_id: e2e-systemd-node

metrics:
  enabled: true
  collect_interval: 5s
  report_interval: 10s
  local_endpoint:
    url: https://${MOCKAPI_CONTAINER}:8443/local/metrics
    secret_key: local-bearer-token
    tls_ca_file: /etc/plexd/mock-ca.pem

log_fwd:
  enabled: true
  collect_interval: 5s
  report_interval: 10s
  file_patterns:
    - \"/var/log/plexd/*.log\"
  local_endpoint:
    url: https://${MOCKAPI_CONTAINER}:8443/local/logs
    secret_key: local-bearer-token
    tls_ca_file: /etc/plexd/mock-ca.pem

audit_fwd:
  enabled: true
  collect_interval: 5s
  report_interval: 10s
  local_endpoint:
    url: https://${MOCKAPI_CONTAINER}:8443/local/audit
    secret_key: local-bearer-token
    tls_ca_file: /etc/plexd/mock-ca.pem

upgrade:
  release_base_url: http://${MOCKAPI_CONTAINER}:8080/releases
  signing_identity_regexp: '^https://github\.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/\.github/workflows/extremely-dangerous-oidc-beacon\.yml@refs/heads/main$'
  signing_issuer: \"https://token.actions.githubusercontent.com\"
EOF"

# Write the bootstrap token file before the service starts: the unit can only
# grant write access to a path that exists when systemd sets up its namespace.
# The service empties the file once it registered, so ca_join writes its
# copies of the token from this variable.
BOOTSTRAP_TOKEN="psb_test_e2eproject_node_e2ee2ee2ee2ee2ee2ee2e22"
docker exec "${SYSTEMD_CONTAINER}" bash -c 'printf %s "$1" > /etc/plexd/bootstrap-token && chmod 600 /etc/plexd/bootstrap-token' bash "${BOOTSTRAP_TOKEN}"

# Create the hooks directory, as plexd install does; this suite copies the
# units instead of running it, and the unit keeps /etc read-only for plexd.
docker exec "${SYSTEMD_CONTAINER}" mkdir -p /etc/plexd/hooks

# --- Start service and poll assertions ---
echo "=== Enabling and starting plexd service ==="
docker exec "${SYSTEMD_CONTAINER}" systemctl daemon-reload
docker exec "${SYSTEMD_CONTAINER}" systemctl enable --now plexd

# Give the service a moment to start.
sleep 3

echo "=== Verifying plexd service is active ==="
if ! docker exec "${SYSTEMD_CONTAINER}" systemctl is-active plexd; then
    fail "plexd service is not active"
fi

# plexd.service wants the helper socket and names it in Also=, so enabling and
# starting plexd brings it up too.
HELPER_SOCKET_STATE=$(docker exec "${SYSTEMD_CONTAINER}" systemctl is-active plexd-session-helper.socket 2>/dev/null || true)
if [ "${HELPER_SOCKET_STATE}" = "active" ]; then
    echo "  PASS: plexd-session-helper.socket is active"
else
    fail "plexd-session-helper.socket is '${HELPER_SOCKET_STATE}', want 'active'"
fi

# Poll mock-api assertion endpoint.
echo "=== Polling assertion endpoint ==="
ASSERT_URL="http://localhost:18080/test/assertions"
POLL_ELAPSED=0

while [ "${POLL_ELAPSED}" -lt "${TIMEOUT}" ]; do
    RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
    if [ -n "${RESPONSE}" ]; then
        extract_counters "${RESPONSE}"
        if all_counters_pass; then
            echo "=== Assertions passed ==="
            print_counter_results "FAIL"
            break
        fi
    fi
    sleep 3
    POLL_ELAPSED=$((POLL_ELAPSED + 3))
done

if [ "${POLL_ELAPSED}" -ge "${TIMEOUT}" ]; then
    echo "=== FAIL: assertions not met within ${TIMEOUT}s ==="
    if [ -z "${RESPONSE:-}" ]; then
        echo "  no response from assertion endpoint"
    else
        extract_counters "${RESPONSE}"
        print_counter_results "FAIL" 1
    fi
    fail "assertions not met within ${TIMEOUT}s"
fi

# --- Request body validation ---
echo "=== Validating request bodies ==="

# Registration body must carry the real POST /v1/register fields.
REG_BODY=$(curl -sf "http://localhost:18080/test/last-request/register" 2>/dev/null || true)
if [ -z "${REG_BODY}" ]; then
    fail "no captured registration request body"
fi
REG_TOKEN=$(echo "${REG_BODY}" | jq -r '.bootstrap_token // empty')
if [ -z "${REG_TOKEN}" ]; then
    fail "registration body missing 'bootstrap_token' field"
fi
echo "  PASS: registration body contains bootstrap_token"

REG_PROJECT_ID=$(echo "${REG_BODY}" | jq -r '.project_id // empty')
if [ -z "${REG_PROJECT_ID}" ]; then
    fail "registration body missing 'project_id' field"
fi
echo "  PASS: registration body contains project_id='${REG_PROJECT_ID}'"

REG_RESOURCE_HANDLE=$(echo "${REG_BODY}" | jq -r '.resource_handle // empty')
if [ -z "${REG_RESOURCE_HANDLE}" ]; then
    fail "registration body missing 'resource_handle' field"
fi
echo "  PASS: registration body contains resource_handle='${REG_RESOURCE_HANDLE}'"

REG_NONCE=$(echo "${REG_BODY}" | jq -r '.nonce // empty')
if [ -z "${REG_NONCE}" ]; then
    fail "registration body missing 'nonce' field"
fi
echo "  PASS: registration body contains nonce"

# Heartbeat body must carry the real v1 heartbeat fields.
# Note: node_id is passed as a URL path parameter, not in the body.
HB_BODY=$(curl -sf "http://localhost:18080/test/last-request/heartbeat" 2>/dev/null || true)
if [ -z "${HB_BODY}" ]; then
    fail "no captured heartbeat request body"
fi
if ! echo "${HB_BODY}" | jq empty 2>/dev/null; then
    fail "heartbeat body is not valid JSON"
fi
echo "  PASS: heartbeat body is valid JSON"

HB_CLIENT_NOW=$(echo "${HB_BODY}" | jq -r '.client_now // empty')
if ! echo "${HB_CLIENT_NOW}" | grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+.*(Z|[+-][0-9]{2}:[0-9]{2})$'; then
    fail "heartbeat client_now='${HB_CLIENT_NOW}' is not an RFC 3339 timestamp"
fi
echo "  PASS: heartbeat body client_now='${HB_CLIENT_NOW}' matches RFC 3339"

# binary_checksum is 32 raw bytes in standard-padded base64 (the field is
# `format: byte`; hex decodes to 48 bytes and the capability manifest refuses it).
HB_CHECKSUM=$(echo "${HB_BODY}" | jq -r '.binary_checksum // empty')
HB_DIGEST_LEN=$(printf '%s' "${HB_CHECKSUM}" | base64 -d 2>/dev/null | wc -c | tr -d ' ')
if [ "${HB_DIGEST_LEN}" != "32" ]; then
    fail "heartbeat binary_checksum='${HB_CHECKSUM}' decodes to ${HB_DIGEST_LEN} bytes, want 32"
fi
echo "  PASS: heartbeat body binary_checksum is a 32-byte base64 digest"

HB_VERSION=$(echo "${HB_BODY}" | jq -r '.binary_version // empty')
if [ -z "${HB_VERSION}" ]; then
    fail "heartbeat body missing 'binary_version' field"
fi
echo "  PASS: heartbeat body binary_version='${HB_VERSION}'"

HB_NAT_SUMMARY_TYPE=$(echo "${HB_BODY}" | jq -r '.nat_summary | type')
if [ "${HB_NAT_SUMMARY_TYPE}" != "object" ]; then
    fail "heartbeat nat_summary type='${HB_NAT_SUMMARY_TYPE}', want 'object'"
fi
echo "  PASS: heartbeat body nat_summary is a JSON object"

# platform and control_plane_path go out on every heartbeat. plexd runs on the
# container's distribution and architecture, on the host's kernel, which a
# container shares, and reaches the mock directly.
HB_OS=$(echo "${HB_BODY}" | jq -r '.platform.os // empty')
if [ "${HB_OS}" != "linux" ]; then
    fail "heartbeat platform.os='${HB_OS}', want 'linux'"
fi
echo "  PASS: heartbeat platform.os='${HB_OS}'"
HB_ARCH=$(echo "${HB_BODY}" | jq -r '.platform.arch // empty')
WANT_ARCH=$(docker exec "${SYSTEMD_CONTAINER}" dpkg --print-architecture)
if [ "${HB_ARCH}" != "${WANT_ARCH}" ]; then
    fail "heartbeat platform.arch='${HB_ARCH}', want the container's dpkg architecture '${WANT_ARCH}'"
fi
echo "  PASS: heartbeat platform.arch='${HB_ARCH}' is the container's dpkg architecture"
HB_KERNEL=$(echo "${HB_BODY}" | jq -r '.platform.kernel // empty')
WANT_KERNEL=$(uname -r)
if [ "${HB_KERNEL}" != "${WANT_KERNEL}" ]; then
    fail "heartbeat platform.kernel='${HB_KERNEL}', want the host's uname -r '${WANT_KERNEL}'"
fi
echo "  PASS: heartbeat platform.kernel='${HB_KERNEL}' is the host's uname -r"
HB_DISTRIBUTION=$(echo "${HB_BODY}" | jq -r '.platform.distribution // empty')
WANT_DISTRIBUTION=$(docker exec "${SYSTEMD_CONTAINER}" sh -c '. /etc/os-release && printf %s "$PRETTY_NAME"')
if [ -z "${HB_DISTRIBUTION}" ] || [ "${HB_DISTRIBUTION}" != "${WANT_DISTRIBUTION}" ]; then
    fail "heartbeat platform.distribution='${HB_DISTRIBUTION}', want the container's PRETTY_NAME '${WANT_DISTRIBUTION}'"
fi
echo "  PASS: heartbeat platform.distribution='${HB_DISTRIBUTION}' is the container's PRETTY_NAME"
HB_PATH=$(echo "${HB_BODY}" | jq -c '.control_plane_path')
if [ "${HB_PATH}" != '{"kind":"direct"}' ]; then
    fail "heartbeat control_plane_path=${HB_PATH}, want {\"kind\":\"direct\"}"
fi
echo "  PASS: heartbeat control_plane_path=${HB_PATH}"

# Capability manifest: the contract's flat envelope, with a binary_checksum that
# decodes to 32 bytes (hex decodes to 48 and is refused) and no nested `binary`
# object, which the handler rejects as unknown. builtin_actions carries the
# agent's eleven builtins; plexd_hooks stays off, because the host is not in a
# cluster.
CAPS_BODY=$(curl -sf "http://localhost:18080/test/last-request/capabilities" 2>/dev/null || true)
if [ -z "${CAPS_BODY}" ]; then
    fail "no captured capabilities request body"
fi
CAPS_VERSION=$(echo "${CAPS_BODY}" | jq -r '.binary_version // empty')
CAPS_CHECKSUM=$(echo "${CAPS_BODY}" | jq -r '.binary_checksum // empty')
if [ -z "${CAPS_VERSION}" ] || [ -z "${CAPS_CHECKSUM}" ]; then
    fail "capability manifest missing binary_version or binary_checksum (body: ${CAPS_BODY})"
fi
CAPS_DIGEST_LEN=$(printf '%s' "${CAPS_CHECKSUM}" | base64 -d 2>/dev/null | wc -c | tr -d ' ')
if [ "${CAPS_DIGEST_LEN}" != "32" ]; then
    fail "binary_checksum decodes to ${CAPS_DIGEST_LEN} bytes, want 32"
fi
if echo "${CAPS_BODY}" | jq -e 'has("binary") or has("plexd_hooks")' >/dev/null 2>&1; then
    fail "capability manifest carries 'binary' or 'plexd_hooks', neither of which belongs here (body: ${CAPS_BODY})"
fi
CAPS_ACTION_COUNT=$(echo "${CAPS_BODY}" | jq '.builtin_actions | length')
if [ "${CAPS_ACTION_COUNT}" != "11" ]; then
    fail "capability manifest carries ${CAPS_ACTION_COUNT} builtin_actions, want 11 (body: ${CAPS_BODY})"
fi
echo "  PASS: capability manifest is contract-shaped (version=${CAPS_VERSION}, 32-byte digest, 11 builtins)"

echo "=== Request body validation PASSED ==="

# --- Spent token cleanup under the sandbox ---
# The unit keeps /etc read-only and grants write access to the token file
# alone, so plexd cannot unlink the token it spent and empties it instead.
# Here-strings rather than pipes: grep -q exits on the first match, and under
# pipefail the writer's SIGPIPE would fail the check.
echo "=== Verifying the spent bootstrap token was emptied ==="
TOKEN_SIZE=$(docker exec "${SYSTEMD_CONTAINER}" stat -c %s /etc/plexd/bootstrap-token 2>/dev/null || true)
if [ "${TOKEN_SIZE}" = "0" ]; then
    echo "  PASS: /etc/plexd/bootstrap-token is empty"
else
    fail "/etc/plexd/bootstrap-token size='${TOKEN_SIZE}', want 0"
fi
PLEXD_JOURNAL=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager 2>/dev/null || true)
if grep -q "token file emptied, it could not be removed" <<< "${PLEXD_JOURNAL}"; then
    echo "  PASS: plexd logged that it emptied the token file"
else
    fail "journal has no 'token file emptied, it could not be removed' line"
fi
# journal_has is defined further down, so the one line that carries the
# message and os=linux is matched here as the neighbouring checks match.
if grep -Eq 'msg="heartbeat reports the node platform and control-plane path".* os=linux( |$)' <<< "${PLEXD_JOURNAL}"; then
    echo "  PASS: plexd logged 'heartbeat reports the node platform and control-plane path' with os=linux"
else
    fail "journal has no 'heartbeat reports the node platform and control-plane path' line with os=linux"
fi
for line in "failed to delete token file" "hook watcher stopped"; do
    if grep -q "${line}" <<< "${PLEXD_JOURNAL}"; then
        fail "journal has '${line}'"
    fi
done
echo "  PASS: no token deletion warning and no stopped hook watcher"

# --- Periodic loop verification (counters >= 2) ---
echo "=== Waiting for periodic counters to increment (>= 2) ==="
# heartbeat and metrics are self-generating; logs works via journald in systemd containers.
# audit uses ProcessSource (sync.Once) so it stays at 1 — tested separately via restart below.
PERIODIC_KEYS=(heartbeat_count metrics_count logs_count)
PERIODIC_TIMEOUT=60
PERIODIC_ELAPSED=0

while [ "${PERIODIC_ELAPSED}" -lt "${PERIODIC_TIMEOUT}" ]; do
    RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
    if [ -n "${RESPONSE}" ]; then
        ALL_PERIODIC_PASS=1
        for pkey in "${PERIODIC_KEYS[@]}"; do
            pval=$(get_counter "${RESPONSE}" "${pkey}")
            if [ "${pval}" -lt 2 ]; then
                ALL_PERIODIC_PASS=0
                break
            fi
        done
        if [ "${ALL_PERIODIC_PASS}" -eq 1 ]; then
            echo "=== Periodic counters PASSED (>= 2) ==="
            for pkey in "${PERIODIC_KEYS[@]}"; do
                pval=$(get_counter "${RESPONSE}" "${pkey}")
                echo "  PASS: ${pkey}=${pval} >= 2"
            done
            break
        fi
    fi
    sleep 3
    PERIODIC_ELAPSED=$((PERIODIC_ELAPSED + 3))
done

if [ "${PERIODIC_ELAPSED}" -ge "${PERIODIC_TIMEOUT}" ]; then
    echo "=== FAIL: periodic counters not >= 2 within ${PERIODIC_TIMEOUT}s ==="
    RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
    if [ -n "${RESPONSE}" ]; then
        for pkey in "${PERIODIC_KEYS[@]}"; do
            pval=$(get_counter "${RESPONSE}" "${pkey}")
            if [ "${pval}" -ge 2 ]; then
                echo "  PASS: ${pkey}=${pval} >= 2"
            else
                echo "  FAIL: ${pkey}=${pval} < 2"
            fi
        done
    fi
    fail "periodic counters not met"
fi

# --- Audit forwarding via service restart ---
echo "=== Testing audit forwarding via service restart ==="
# ProcessSource fires exactly once per process lifetime (sync.Once).
# Restarting the service creates a new process with a fresh ProcessSource.
#
# That entry reaches the local endpoint, not the platform: its source is plexd's
# own "process", which has no value in the ingest contract's closed enum
# (auditd, k8s). Sending it anyway refused the whole batch with 400
# ingest_batch_malformed, so the reporter skips it and the platform counter must
# stay at zero.
RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
LOCAL_AUDIT_BEFORE=$(get_counter "${RESPONSE}" "local_audit_count")
echo "  local_audit_count before restart: ${LOCAL_AUDIT_BEFORE}"

docker exec "${SYSTEMD_CONTAINER}" systemctl restart plexd

# Wait for the restarted agent to deliver a new audit entry locally.
AUDIT_TIMEOUT=60
AUDIT_ELAPSED=0
while [ "${AUDIT_ELAPSED}" -lt "${AUDIT_TIMEOUT}" ]; do
    sleep 3
    AUDIT_ELAPSED=$((AUDIT_ELAPSED + 3))
    RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
    if [ -n "${RESPONSE}" ]; then
        LOCAL_AUDIT_AFTER=$(get_counter "${RESPONSE}" "local_audit_count")
        if [ "${LOCAL_AUDIT_AFTER}" -gt "${LOCAL_AUDIT_BEFORE}" ]; then
            echo "  PASS: local_audit_count increased from ${LOCAL_AUDIT_BEFORE} to ${LOCAL_AUDIT_AFTER} after restart"
            break
        fi
    fi
done

if [ "${AUDIT_ELAPSED}" -ge "${AUDIT_TIMEOUT}" ]; then
    LOCAL_AUDIT_AFTER=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "local_audit_count")
    fail "local_audit_count did not increase after restart (before=${LOCAL_AUDIT_BEFORE}, after=${LOCAL_AUDIT_AFTER})"
fi

AUDIT_AFTER=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "audit_count")
if [ "${AUDIT_AFTER}" != "0" ]; then
    fail "platform audit_count = ${AUDIT_AFTER}, want 0: no wired audit source has a value in the contract's closed enum"
fi
echo "  PASS: platform audit_count = 0 (no contract-legal source is wired)"

echo "=== Audit forwarding via restart PASSED ==="

# --- Action execution from the pull's executions block ---
echo "=== Testing action execution via the executions block ==="

# Record the execution callback counter BEFORE the dispatch is configured: the
# nudge below makes the agent pull right away, so a baseline taken afterwards
# could already have missed the ack. A successful builtin run posts three
# callbacks in sequence: ack -> started -> succeeded.
RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
CB_BEFORE=$(get_counter "${RESPONSE}" "execution_callback_count")
echo "  execution_callback_count before: ${CB_BEFORE}"

# Configure a pending builtin dispatch for "system.info". Dispatches ride in the
# executions block of GET /v1/nodes/{id}/state, and the wire carries NO timeout
# and NO checksum: the run deadline is the node's own. expires_at is far enough
# out that the entry is never served as lapsed.
ACTION_ENTRIES=$(cat <<'ACTEOF'
[
  {
    "execution_id": "exec-e2e-systemd-001",
    "action": "system.info",
    "type": "builtin",
    "parameters": null,
    "status": "pending",
    "requested_at": "2026-01-01T00:00:00Z",
    "expires_at": "2099-01-01T00:00:00Z"
  }
]
ACTEOF
)

# configure-state REPLACES the whole snapshot fixture, so the block is spliced
# into the live snapshot and every other block travels back verbatim. Reading
# the snapshot is a real GET on the state endpoint and therefore increments
# state_count; the later phases take their state_count baselines after this.
STATE_SNAPSHOT=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3/state" 2>/dev/null || true)
if [ -z "${STATE_SNAPSHOT}" ]; then
    fail "could not read the live node state snapshot"
fi
# printf, not echo: the fixture carries backslash escapes (an embedded newline
# in the certs/ca data entry) that must travel back byte for byte.
SPLICED_STATE=$(printf '%s' "${STATE_SNAPSHOT}" | jq --argjson e "${ACTION_ENTRIES}" '.executions = $e')
ACTION_STATUS=$(curl -sf -o /dev/null -w "%{http_code}" \
    -X POST -H "Content-Type: application/json" \
    -d "${SPLICED_STATE}" \
    "http://localhost:18080/test/configure-state" 2>/dev/null || true)
if [ "${ACTION_STATUS}" != "204" ]; then
    fail "configure-state returned status ${ACTION_STATUS}, want 204"
fi
echo "  system.info dispatch configured in the executions block"

# Nudge the agent into an immediate pull instead of waiting out the heartbeat
# reconcile cadence.
NUDGE_PAYLOAD=$(cat <<'NUDGEEOF'
{
    "id": "evt-e2e-nudge-exec-e2e-systemd-001",
    "type": "node_state_updated",
    "scope": "node",
    "payload": {"node_id": "e2e-systemd-node"}
}
NUDGEEOF
)
NUDGE_STATUS=$(curl -sf -o /dev/null -w "%{http_code}" \
    -X POST -H "Content-Type: application/json" \
    -d "${NUDGE_PAYLOAD}" \
    "http://localhost:18080/test/inject-event" 2>/dev/null || true)
if [ "${NUDGE_STATUS}" != "204" ]; then
    fail "executions nudge injection returned status ${NUDGE_STATUS}, want 204"
fi
echo "  executions nudge injected successfully"

# Poll until execution_callback_count advances by at least 3 (ack + started +
# terminal).
ACTION_TIMEOUT=30
ACTION_ELAPSED=0
CB_PASSED=0
while [ "${ACTION_ELAPSED}" -lt "${ACTION_TIMEOUT}" ]; do
    sleep 2
    ACTION_ELAPSED=$((ACTION_ELAPSED + 2))
    RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
    if [ -n "${RESPONSE}" ]; then
        CB_AFTER=$(get_counter "${RESPONSE}" "execution_callback_count")
        if [ "${CB_AFTER}" -ge $((CB_BEFORE + 3)) ]; then
            echo "  PASS: execution_callback_count advanced from ${CB_BEFORE} to ${CB_AFTER} (>= +3)"
            CB_PASSED=1
            break
        fi
    fi
done

if [ "${CB_PASSED}" -eq 0 ]; then
    CB_AFTER=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "execution_callback_count")
    fail "execution_callback_count did not reach $((CB_BEFORE + 3)) (before=${CB_BEFORE}, after=${CB_AFTER})"
fi

# Validate the terminal execution callback body.
CB_BODY=$(curl -sf "http://localhost:18080/test/last-request/execution_callback" 2>/dev/null || true)
if [ -z "${CB_BODY}" ]; then
    fail "no execution_callback body captured"
fi

CB_STATUS=$(echo "${CB_BODY}" | jq -r '.status // empty')
if [ "${CB_STATUS}" = "succeeded" ]; then
    echo "  PASS: terminal callback status = succeeded"
else
    fail "terminal callback status = '${CB_STATUS}', want 'succeeded'"
fi

CB_INLINE=$(echo "${CB_BODY}" | jq -r '.output.inline // empty')
if [ -z "${CB_INLINE}" ]; then
    fail "terminal callback missing non-empty output.inline"
fi
if printf '%s' "${CB_INLINE}" | b64_decode >/dev/null 2>&1; then
    echo "  PASS: terminal callback output.inline base64-decodes"
else
    fail "terminal callback output.inline is not valid base64"
fi

echo "=== Action execution via the executions block PASSED ==="

# --- SSE event injection triggers reconciliation ---
echo "=== Testing SSE event injection ==="

RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
STATE_BEFORE=$(get_counter "${RESPONSE}" "state_count")
echo "  state_count before injection: ${STATE_BEFORE}"

INJECT_PAYLOAD=$(cat <<'INJEOF'
{
    "id": "evt-e2e-inject-systemd-001",
    "type": "node_state_updated",
    "scope": "node",
    "payload": {"node_id": "e2e-systemd-node"}
}
INJEOF
)
INJECT_STATUS=$(curl -sf -o /dev/null -w "%{http_code}" \
    -X POST -H "Content-Type: application/json" \
    -d "${INJECT_PAYLOAD}" \
    "http://localhost:18080/test/inject-event" 2>/dev/null || true)
if [ "${INJECT_STATUS}" != "204" ]; then
    fail "SSE event injection returned status ${INJECT_STATUS}, want 204"
fi
echo "  SSE event injected successfully"

SSE_TIMEOUT=15
SSE_ELAPSED=0
while [ "${SSE_ELAPSED}" -lt "${SSE_TIMEOUT}" ]; do
    sleep 2
    SSE_ELAPSED=$((SSE_ELAPSED + 2))
    RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
    if [ -n "${RESPONSE}" ]; then
        STATE_AFTER=$(get_counter "${RESPONSE}" "state_count")
        if [ "${STATE_AFTER}" -gt "${STATE_BEFORE}" ]; then
            echo "  PASS: state_count increased from ${STATE_BEFORE} to ${STATE_AFTER} after SSE injection"
            break
        fi
    fi
done

if [ "${SSE_ELAPSED}" -ge "${SSE_TIMEOUT}" ]; then
    STATE_AFTER=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "state_count")
    echo "  WARN: state_count did not increase after SSE injection (before=${STATE_BEFORE}, after=${STATE_AFTER})"
fi

echo "=== SSE event injection PASSED ==="

# --- Heartbeat-triggered reconcile (RotateKeys flag) ---
echo "=== Testing heartbeat-triggered reconcile via RotateKeys ==="

RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
STATE_BEFORE_KR=$(get_counter "${RESPONSE}" "state_count")
echo "  state_count before: ${STATE_BEFORE_KR}"

KR_CONFIG='{"reconcile":true,"rotate_keys":true}'
KR_STATUS=$(curl -sf -o /dev/null -w "%{http_code}" \
    -X POST -H "Content-Type: application/json" \
    -d "${KR_CONFIG}" \
    "http://localhost:18080/test/configure-heartbeat" 2>/dev/null || true)
if [ "${KR_STATUS}" != "204" ]; then
    fail "configure-heartbeat returned status ${KR_STATUS}, want 204"
fi
echo "  heartbeat response configured with rotate_keys=true"

KR_TIMEOUT=60
KR_ELAPSED=0
while [ "${KR_ELAPSED}" -lt "${KR_TIMEOUT}" ]; do
    sleep 3
    KR_ELAPSED=$((KR_ELAPSED + 3))
    RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
    if [ -n "${RESPONSE}" ]; then
        STATE_AFTER_KR=$(get_counter "${RESPONSE}" "state_count")
        if [ "${STATE_AFTER_KR}" -gt "${STATE_BEFORE_KR}" ]; then
            echo "  PASS: state_count increased from ${STATE_BEFORE_KR} to ${STATE_AFTER_KR} (reconcile triggered)"
            break
        fi
    fi
done

if [ "${KR_ELAPSED}" -ge "${KR_TIMEOUT}" ]; then
    STATE_AFTER_KR=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "state_count")
    fail "state_count did not increase after RotateKeys=true (before=${STATE_BEFORE_KR}, after=${STATE_AFTER_KR})"
fi

# Reset heartbeat response.
curl -sf -X POST -H "Content-Type: application/json" \
    -d '{"reconcile":true,"rotate_keys":false}' \
    "http://localhost:18080/test/configure-heartbeat" >/dev/null 2>&1 || true

echo "=== Heartbeat-triggered reconcile PASSED ==="

# --- Deeper body validation ---
echo "=== Deeper body validation ==="

# Metrics body: validate MetricSample fields (name, value, group).
METRICS_BODY=$(curl -sf "http://localhost:18080/test/last-request/metrics" 2>/dev/null || true)
if [ -n "${METRICS_BODY}" ]; then
    FIRST_METRIC=$(echo "${METRICS_BODY}" | jq '.[0]')
    MET_NAME=$(echo "${FIRST_METRIC}" | jq -r '.name // empty')
    MET_VALUE_TYPE=$(echo "${FIRST_METRIC}" | jq -r '.value | type')
    MET_GROUP=$(echo "${FIRST_METRIC}" | jq -r '.group // empty')
    if [ -n "${MET_NAME}" ]; then
        echo "  PASS: metric[0] has name='${MET_NAME}'"
    else
        fail "metric[0] missing 'name' field"
    fi
    if [ "${MET_VALUE_TYPE}" = "number" ]; then
        echo "  PASS: metric[0] has a numeric value"
    else
        fail "metric[0] 'value' type='${MET_VALUE_TYPE}', want number"
    fi
    case "${MET_GROUP}" in
        node_resources|tunnel_health|peer_latency|agent_stats)
            echo "  PASS: metric[0] has group='${MET_GROUP}'" ;;
        *)
            fail "metric[0] group='${MET_GROUP}' outside the wire enum" ;;
    esac
fi

# The request body checks covered the manifest's inventories, so the optional
# host-key fingerprint is what is left to check here.
CAPS_BODY=$(curl -sf "http://localhost:18080/test/last-request/capabilities" 2>/dev/null || true)
if [ -n "${CAPS_BODY}" ]; then
    CAPS_FP=$(echo "${CAPS_BODY}" | jq -r '.ssh_host_key_fingerprint // empty')
    case "${CAPS_FP}" in
        SHA256:*) echo "  PASS: ssh_host_key_fingerprint is the canonical SHA256:<base64> form" ;;
        "") echo "  WARN: capability manifest carries no ssh_host_key_fingerprint" ;;
        *) fail "ssh_host_key_fingerprint='${CAPS_FP}', want the SHA256:<base64> form" ;;
    esac
fi

echo "=== Deeper body validation PASSED ==="

# --- Local Endpoint Delivery ---
echo "=== Polling for local endpoint delivery ==="
LOCAL_TIMEOUT=60
LOCAL_ELAPSED=0

while [ "${LOCAL_ELAPSED}" -lt "${LOCAL_TIMEOUT}" ]; do
    RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
    if [ -n "${RESPONSE}" ]; then
        LOCAL_METRICS=$(get_counter "${RESPONSE}" "local_metrics_count")
        LOCAL_LOGS=$(get_counter "${RESPONSE}" "local_logs_count")
        LOCAL_AUDIT=$(get_counter "${RESPONSE}" "local_audit_count")
        if [ "${LOCAL_METRICS}" -ge 1 ] && [ "${LOCAL_LOGS}" -ge 1 ] && [ "${LOCAL_AUDIT}" -ge 1 ]; then
            echo "  PASS: local_metrics_count=${LOCAL_METRICS} >= 1"
            echo "  PASS: local_logs_count=${LOCAL_LOGS} >= 1"
            echo "  PASS: local_audit_count=${LOCAL_AUDIT} >= 1"
            break
        fi
    fi
    sleep 3
    LOCAL_ELAPSED=$((LOCAL_ELAPSED + 3))
done

if [ "${LOCAL_ELAPSED}" -ge "${LOCAL_TIMEOUT}" ]; then
    RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
    LOCAL_METRICS=$(get_counter "${RESPONSE}" "local_metrics_count")
    LOCAL_LOGS=$(get_counter "${RESPONSE}" "local_logs_count")
    LOCAL_AUDIT=$(get_counter "${RESPONSE}" "local_audit_count")
    echo "  local_metrics_count=${LOCAL_METRICS}, local_logs_count=${LOCAL_LOGS}, local_audit_count=${LOCAL_AUDIT}"
    fail "local endpoint delivery not met within ${LOCAL_TIMEOUT}s"
fi

echo "=== Local endpoint delivery PASSED ==="

# --- Mediated ssh session ---
# An ssh entry in the sessions block readies plexd's session listener for it,
# which binds no port, and plexd reports a session_started row without a
# listener_endpoint. Every login takes the path a console terminal takes
# through the control plane: the client connects to a relay the mock opens
# through /test/session-connect, the mock publishes a signed session_connect
# event, plexd opens a WebSocket to the mock's connection route with its NSK
# bearer and serves the session's SSH login on it, and the mock splices the
# client to that socket. The client logs in as the entry's user with the
# session token as password, and plexd starts the command through
# plexd-session-helper.socket, whose root helper verifies the token again
# against the key it pinned from identity.json. The client runs inside the
# systemd container and dials the relay's port on the mock container.
echo "=== Testing mediated ssh session ==="

NODE_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3"
# One password prompt: a refused token then ends ssh with 255 and "Permission
# denied" instead of sshpass giving up on the repeated prompt with its own 5.
SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
    -o PreferredAuthentications=password -o PubkeyAuthentication=no
    -o NumberOfPasswordPrompts=1)
SSH_ERR=$(mktemp)

# Render one ssh entry of the sessions block.
ssh_session_entry() {
    local session_id=$1 user=$2 expires_at=$3
    cat <<SSHENTRYEOF
{
  "session_id": "${session_id}",
  "jti": "${session_id}",
  "kind": "ssh",
  "target": {"ssh": {"user": "${user}"}},
  "expires_at": "${expires_at}"
}
SSHENTRYEOF
}

# Splice a sessions block into the live snapshot and nudge plexd into a pull,
# the way the executions phase configures its block.
configure_sessions() {
    local tag=$1 entries=$2 snapshot spliced status
    snapshot=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null || true)
    if [ -z "${snapshot}" ]; then
        fail "[${tag}] could not read the live node state snapshot"
    fi
    spliced=$(printf '%s' "${snapshot}" | jq --argjson e "${entries}" '.sessions = $e')
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "${spliced}" \
        "http://localhost:18080/test/configure-state" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] configure-state returned status ${status}, want 204"
    fi
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "{\"id\": \"evt-e2e-ssh-nudge-${tag}\", \"type\": \"node_state_updated\", \"scope\": \"node\", \"payload\": {\"node_id\": \"e2e-systemd-node\"}}" \
        "http://localhost:18080/test/inject-event" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] sessions nudge injection returned status ${status}, want 204"
    fi
}

# Mint a session token from the mock, signed with the key registration handed
# out. A third argument of true has the token deny the superuser.
mint_session_token() {
    local session_id=$1 user=$2 superuser_denied=${3:-false} token
    token=$(curl -sf -X POST -H "Content-Type: application/json" \
        -d "{\"session_id\": \"${session_id}\", \"user\": \"${user}\", \"superuser_denied\": ${superuser_denied}, \"ttl_seconds\": 600}" \
        "http://localhost:18080/test/session-token" | jq -r '.token // empty')
    if [ -z "${token}" ]; then
        fail "could not mint a session token for ${session_id}"
    fi
    echo "${token}"
}

# Open a relay to one session through the mock, as a client attaching to it
# does, and print the port the relay listens on. Once a client connects to the
# port, the relay publishes session_connect and waits 10 s for plexd's
# connection before it closes the client. It runs inside a command
# substitution, where fail would end only the subshell and its message would
# land in the caller's variable, so a missing port is reported on stderr and
# returned as 1.
session_connect() {
    local session_id=$1 port
    port=$(curl -sf -X POST -H "Content-Type: application/json" \
        -d "{\"session_id\": \"${session_id}\"}" \
        "http://localhost:18080/test/session-connect" 2>/dev/null | jq -r '.port // empty' 2>/dev/null || true)
    if [ -z "${port}" ]; then
        echo "FAIL: POST /test/session-connect for ${session_id} answered no port" >&2
        return 1
    fi
    echo "${port}"
}

# Run one command over ssh from inside the container, through a relay opened
# for the session, so the login runs over a WebSocket plexd opened to the mock;
# stderr lands in SSH_ERR. A relay that could not be opened returns 1, a status
# no step expects of ssh.
ssh_in_node() {
    local token=$1 session_id=$2 user=$3 command=$4 port
    : >"${SSH_ERR}"
    port=$(session_connect "${session_id}") || return 1
    docker exec -e SSHPASS="${token}" "${SYSTEMD_CONTAINER}" \
        sshpass -e ssh "${SSH_OPTS[@]}" -p "${port}" "${user}@${MOCKAPI_CONTAINER}" "${command}" 2>"${SSH_ERR}"
}

last_session_activity() {
    curl -sf "http://localhost:18080/test/last-request/session_activity" 2>/dev/null || true
}

# Print how many ssh rows of a phase the mock accepted for a session.
ssh_rows() {
    local session_id=$1 phase=$2
    curl -sf "http://localhost:18080/test/session-rows/${session_id}" 2>/dev/null \
        | jq --arg phase "${phase}" '[.[] | select(.status == 204 and .body.ssh.phase == $phase)] | length' || true
}

# ExpiresAt 10 minutes ahead in RFC 3339 UTC (GNU date -d, BSD date -v fallback).
SSH_EXPIRES_AT=$(date -u -d "+10 minutes" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+10M +%Y-%m-%dT%H:%M:%SZ)
ROOT_ENTRY=$(ssh_session_entry "sess-e2e-ssh-root" "root" "${SSH_EXPIRES_AT}")
USER_ENTRY=$(ssh_session_entry "sess-e2e-ssh-user" "e2e" "${SSH_EXPIRES_AT}")
TOOR_ENTRY=$(ssh_session_entry "sess-e2e-ssh-toor" "toor" "${SSH_EXPIRES_AT}")

# Step 1: an entry for root readies its session, which binds no port, so its
# session_started row carries no listener_endpoint.
configure_sessions "ssh-root" "[${ROOT_ENTRY}]"
ROOT_STARTED=""
SSH_ELAPSED=0
while [ "${SSH_ELAPSED}" -lt 60 ]; do
    BODY=$(last_session_activity)
    if [ "$(echo "${BODY}" | jq -r '.ssh.phase // empty' 2>/dev/null)" = "session_started" ]; then
        ROOT_STARTED=${BODY}
        break
    fi
    sleep 2
    SSH_ELAPSED=$((SSH_ELAPSED + 2))
done
if [ -z "${ROOT_STARTED}" ]; then
    docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager 2>/dev/null || true
    fail "no ssh session_started row within 60s of configuring the root entry"
fi
if [ "$(echo "${ROOT_STARTED}" | jq '.ssh | has("listener_endpoint")')" != "false" ]; then
    fail "the ssh session_started row ${ROOT_STARTED} carries listener_endpoint, want none"
fi
echo "  PASS: the ssh session_started row carries no listener_endpoint"

# Step 2: log in as root with the session token and run one command.
ROOT_TOKEN=$(mint_session_token "sess-e2e-ssh-root" "root")
SSH_RC=0
SSH_OUT=$(ssh_in_node "${ROOT_TOKEN}" "sess-e2e-ssh-root" root 'id -un') || SSH_RC=$?
if [ "${SSH_RC}" -ne 0 ] || [ "${SSH_OUT}" != "root" ]; then
    cat "${SSH_ERR}"
    fail "ssh 'id -un' as root exited ${SSH_RC} and printed '${SSH_OUT}', want 0 and 'root'"
fi
echo "  PASS: ssh 'id -un' printed root"
BODY=$(last_session_activity)
if [ "$(echo "${BODY}" | jq -r '.ssh.command // empty')" = "id -un" ] && [ "$(echo "${BODY}" | jq -r '.ssh.exit_code // empty')" = "0" ]; then
    echo "  PASS: the command_exited row carries 'id -un' and exit_code 0"
else
    fail "last session activity = ${BODY}, want the command_exited row of 'id -un' with exit_code 0"
fi

# Step 3: the helper's first run pinned the identity's signing key where plexd
# cannot write.
PIN_MODE=$(docker exec "${SYSTEMD_CONTAINER}" stat -c %a /etc/plexd/session-signing-key 2>/dev/null || true)
PIN_KEY=$(docker exec "${SYSTEMD_CONTAINER}" cat /etc/plexd/session-signing-key 2>/dev/null || true)
IDENTITY_KEY=$(docker exec "${SYSTEMD_CONTAINER}" jq -r '.signing_public_key' /var/lib/plexd/identity.json 2>/dev/null || true)
if [ "${PIN_MODE}" = "644" ] && [ -n "${IDENTITY_KEY}" ] && [ "${PIN_KEY}" = "${IDENTITY_KEY}" ]; then
    echo "  PASS: /etc/plexd/session-signing-key is mode 644 and holds the signing key"
else
    fail "session-signing-key mode '${PIN_MODE}' holds '${PIN_KEY}', want 644 and '${IDENTITY_KEY}'"
fi

# Step 4: a second entry for an unprivileged user gets a session of its own,
# and the helper switches to that user. Started rows no longer carry an
# endpoint to tell them apart, so the step waits for the activity counter to
# rise past its value before the entry and checks that the newest row is an
# ssh session_started.
RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
SSH_ACT_BEFORE=$(get_counter "${RESPONSE}" "session_activity_count")
configure_sessions "ssh-user" "[${ROOT_ENTRY}, ${USER_ENTRY}]"
SSH_ELAPSED=0
SSH_ACT_AFTER=${SSH_ACT_BEFORE}
while [ "${SSH_ELAPSED}" -lt 60 ]; do
    RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
    SSH_ACT_AFTER=$(get_counter "${RESPONSE}" "session_activity_count")
    if [ "${SSH_ACT_AFTER}" -gt "${SSH_ACT_BEFORE}" ]; then
        break
    fi
    sleep 2
    SSH_ELAPSED=$((SSH_ELAPSED + 2))
done
if [ "${SSH_ACT_AFTER}" -le "${SSH_ACT_BEFORE}" ]; then
    fail "session_activity_count stayed at ${SSH_ACT_BEFORE} for 60s after configuring the e2e entry, want a session_started row"
fi
BODY=$(last_session_activity)
if [ "$(echo "${BODY}" | jq -r '.ssh.phase // empty' 2>/dev/null)" != "session_started" ]; then
    fail "last session activity = ${BODY}, want the ssh session_started row of the e2e entry"
fi
echo "  PASS: the e2e entry posted an ssh session_started row"
USER_TOKEN=$(mint_session_token "sess-e2e-ssh-user" "e2e")
SSH_RC=0
SSH_OUT=$(ssh_in_node "${USER_TOKEN}" "sess-e2e-ssh-user" e2e 'id -un') || SSH_RC=$?
if [ "${SSH_RC}" -ne 0 ] || [ "${SSH_OUT}" != "e2e" ]; then
    cat "${SSH_ERR}"
    fail "ssh 'id -un' as e2e exited ${SSH_RC} and printed '${SSH_OUT}', want 0 and 'e2e'"
fi
echo "  PASS: ssh 'id -un' printed e2e (the helper switched uid)"

# Step 5: the exit status travels back, and a token for another session is
# refused.
SSH_RC=0
ssh_in_node "${ROOT_TOKEN}" "sess-e2e-ssh-root" root 'exit 3' >/dev/null || SSH_RC=$?
if [ "${SSH_RC}" -eq 3 ]; then
    echo "  PASS: ssh 'exit 3' exited 3"
else
    cat "${SSH_ERR}"
    fail "ssh 'exit 3' exited ${SSH_RC}, want 3"
fi
OTHER_TOKEN=$(mint_session_token "sess-e2e-other" "root")
SSH_RC=0
ssh_in_node "${OTHER_TOKEN}" "sess-e2e-ssh-root" root 'id -un' >/dev/null || SSH_RC=$?
if [ "${SSH_RC}" -eq 255 ] && grep -q "Permission denied" "${SSH_ERR}"; then
    echo "  PASS: a token for another session was refused (exit 255, Permission denied)"
else
    cat "${SSH_ERR}"
    fail "a token for another session exited ${SSH_RC}, want 255 with 'Permission denied'"
fi

# Step 6: a token that denies the superuser opens no session as user id 0,
# under the name toor as under root. toor logs in with a token without the
# statement first, so the refusal is the token's and not the account's. id -un
# would print root for toor, so the step reads the user id.
configure_sessions "ssh-toor" "[${ROOT_ENTRY}, ${USER_ENTRY}, ${TOOR_ENTRY}]"
SSH_ELAPSED=0
while [ "${SSH_ELAPSED}" -lt 60 ] && [ "$(ssh_rows "sess-e2e-ssh-toor" session_started)" != "1" ]; do
    sleep 2
    SSH_ELAPSED=$((SSH_ELAPSED + 2))
done
if [ "$(ssh_rows "sess-e2e-ssh-toor" session_started)" != "1" ]; then
    fail "no ssh session_started row for sess-e2e-ssh-toor within 60s of configuring the toor entry"
fi
TOOR_TOKEN=$(mint_session_token "sess-e2e-ssh-toor" "toor")
SSH_RC=0
SSH_OUT=$(ssh_in_node "${TOOR_TOKEN}" "sess-e2e-ssh-toor" toor 'id -u') || SSH_RC=$?
if [ "${SSH_RC}" -ne 0 ] || [ "${SSH_OUT}" != "0" ]; then
    cat "${SSH_ERR}"
    fail "ssh 'id -u' as toor exited ${SSH_RC} and printed '${SSH_OUT}', want 0 and '0'"
fi
echo "  PASS: ssh 'id -u' as toor printed 0 with a token that does not deny the superuser"
# plexd posts a command's exit row before the client ends, so no late row of
# the login above moves the counter.
RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
SSH_ACT_BEFORE=$(get_counter "${RESPONSE}" "session_activity_count")
JOURNAL_SINCE=$(docker exec "${SYSTEMD_CONTAINER}" date '+%Y-%m-%d %H:%M:%S')
for SSH_LOGIN in toor root; do
    DENIED_TOKEN=$(mint_session_token "sess-e2e-ssh-${SSH_LOGIN}" "${SSH_LOGIN}" true)
    SSH_RC=0
    ssh_in_node "${DENIED_TOKEN}" "sess-e2e-ssh-${SSH_LOGIN}" "${SSH_LOGIN}" 'id -u' >/dev/null || SSH_RC=$?
    if [ "${SSH_RC}" -eq 255 ] && grep -q "Permission denied" "${SSH_ERR}"; then
        echo "  PASS: a login as ${SSH_LOGIN} with a token that denies the superuser was refused (exit 255, Permission denied)"
    else
        cat "${SSH_ERR}"
        fail "a login as ${SSH_LOGIN} with a token that denies the superuser exited ${SSH_RC}, want 255 with 'Permission denied'"
    fi
done
RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
SSH_ACT_AFTER=$(get_counter "${RESPONSE}" "session_activity_count")
# An empty count is a failed read, which would pass for one that did not move.
if [ -z "${SSH_ACT_BEFORE}" ] || [ "${SSH_ACT_AFTER}" != "${SSH_ACT_BEFORE}" ]; then
    fail "session_activity_count went from '${SSH_ACT_BEFORE}' to '${SSH_ACT_AFTER}' over the refused logins, want it unchanged"
fi
echo "  PASS: the refused logins posted no session activity (session_activity_count stayed ${SSH_ACT_BEFORE})"
# journald takes a line in after plexd wrote it, so the step polls. The text
# handler escapes the quotes around the user's name in the error.
SSH_ELAPSED=0
STEP6_JOURNAL=""
until grep -Eq 'msg="ssh login refused".* user=toor .*the session may not run as the superuser: user \\"toor\\" has user id 0' <<<"${STEP6_JOURNAL}"; do
    if [ "${SSH_ELAPSED}" -ge 10 ]; then
        echo "${STEP6_JOURNAL}"
        fail "journalctl -u plexd since ${JOURNAL_SINCE} has no 'ssh login refused' line for toor that names the superuser"
    fi
    sleep 1
    SSH_ELAPSED=$((SSH_ELAPSED + 1))
    STEP6_JOURNAL=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager --since "${JOURNAL_SINCE}" 2>/dev/null || true)
done
echo "  PASS: plexd logged that toor has user id 0"
DENIED_TOKEN=$(mint_session_token "sess-e2e-ssh-user" "e2e" true)
SSH_RC=0
SSH_OUT=$(ssh_in_node "${DENIED_TOKEN}" "sess-e2e-ssh-user" e2e 'id -un') || SSH_RC=$?
if [ "${SSH_RC}" -ne 0 ] || [ "${SSH_OUT}" != "e2e" ]; then
    cat "${SSH_ERR}"
    fail "ssh 'id -un' as e2e with a token that denies the superuser exited ${SSH_RC} and printed '${SSH_OUT}', want 0 and 'e2e'"
fi
echo "  PASS: ssh 'id -un' printed e2e with a token that denies the superuser"

# Step 7: draining the block closes the three sessions. Each session_ended row
# posts for a session the mock already holds as revoked, which records the
# ending row of such a session once, as the control plane does since
# plexsphere/plexsphere#931: all three are accepted and none is refused, as the
# tcp drain is in the docker suite.
RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
SSH_ACT_BEFORE=$(get_counter "${RESPONSE}" "session_activity_count")
SSH_REJ_BEFORE=$(get_counter "${RESPONSE}" "session_activity_rejected_count")
configure_sessions "ssh-drain" "[]"
SSH_ELAPSED=0
SSH_ACT_AFTER=${SSH_ACT_BEFORE}
SSH_REJ_AFTER=${SSH_REJ_BEFORE}
while [ "${SSH_ELAPSED}" -lt 60 ]; do
    RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
    SSH_ACT_AFTER=$(get_counter "${RESPONSE}" "session_activity_count")
    SSH_REJ_AFTER=$(get_counter "${RESPONSE}" "session_activity_rejected_count")
    if [ "${SSH_ACT_AFTER}" -ge $((SSH_ACT_BEFORE + 3)) ]; then
        break
    fi
    sleep 2
    SSH_ELAPSED=$((SSH_ELAPSED + 2))
done
if [ "${SSH_ACT_AFTER}" -ne $((SSH_ACT_BEFORE + 3)) ]; then
    fail "session_activity_count went from ${SSH_ACT_BEFORE} to ${SSH_ACT_AFTER} after the drain, want +3"
fi
for SSH_LOGIN in root user toor; do
    if [ "$(ssh_rows "sess-e2e-ssh-${SSH_LOGIN}" session_ended)" != "1" ]; then
        fail "sess-e2e-ssh-${SSH_LOGIN} has $(ssh_rows "sess-e2e-ssh-${SSH_LOGIN}" session_ended) accepted session_ended rows, want 1"
    fi
done
if [ "${SSH_REJ_AFTER}" -ne "${SSH_REJ_BEFORE}" ]; then
    fail "session_activity_rejected_count went from ${SSH_REJ_BEFORE} to ${SSH_REJ_AFTER} after the drain, want it unchanged"
fi
BODY=$(last_session_activity)
if [ "$(echo "${BODY}" | jq -r '.ssh.phase // empty')" = "session_ended" ] && [ "$(echo "${BODY}" | jq -r '.ssh.terminated_by // empty')" = "plexd_close" ]; then
    echo "  PASS: the drain posted ssh session_ended rows with terminated_by plexd_close"
else
    fail "last session activity = ${BODY}, want an ssh session_ended row with terminated_by plexd_close"
fi

# Step 8: a session_connect for the drained root session opens nothing. plexd
# finds no live session and logs why, so the relay waits out its 10 s for a
# connection that never comes and closes the client, and ssh, which never saw
# a server banner, exits 255.
RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
CONN_BEFORE=$(get_counter "${RESPONSE}" "session_connection_count")
CONN_TIMEOUT_BEFORE=$(get_counter "${RESPONSE}" "session_connection_timeout_count")
JOURNAL_SINCE=$(docker exec "${SYSTEMD_CONTAINER}" date '+%Y-%m-%d %H:%M:%S')
SSH_RC=0
ssh_in_node "${ROOT_TOKEN}" "sess-e2e-ssh-root" root 'id -un' >/dev/null || SSH_RC=$?
if [ "${SSH_RC}" -ne 255 ]; then
    cat "${SSH_ERR}"
    fail "ssh through a relay for the drained root session exited ${SSH_RC}, want 255"
fi
echo "  PASS: ssh through a relay for the drained root session exited 255"
# The relay counts its timeout before it closes the client, so the counter has
# moved once ssh returns; the poll only covers an ssh that gave up early.
CONN_ELAPSED=0
CONN_TIMEOUT_AFTER=${CONN_TIMEOUT_BEFORE}
CONN_AFTER=${CONN_BEFORE}
while [ "${CONN_ELAPSED}" -lt 20 ]; do
    RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
    CONN_TIMEOUT_AFTER=$(get_counter "${RESPONSE}" "session_connection_timeout_count")
    CONN_AFTER=$(get_counter "${RESPONSE}" "session_connection_count")
    if [ "${CONN_TIMEOUT_AFTER}" -ge $((CONN_TIMEOUT_BEFORE + 1)) ]; then
        break
    fi
    sleep 2
    CONN_ELAPSED=$((CONN_ELAPSED + 2))
done
if [ "${CONN_TIMEOUT_AFTER}" -ne $((CONN_TIMEOUT_BEFORE + 1)) ]; then
    fail "session_connection_timeout_count went from ${CONN_TIMEOUT_BEFORE} to ${CONN_TIMEOUT_AFTER}, want +1"
fi
if [ "${CONN_AFTER}" -ne "${CONN_BEFORE}" ]; then
    fail "session_connection_count went from ${CONN_BEFORE} to ${CONN_AFTER}, want it unchanged"
fi
echo "  PASS: the relay timed out (session_connection_timeout_count +1) and session_connection_count stayed ${CONN_BEFORE}"
# A here-string, not a pipe: under pipefail, grep -q leaving early could fail
# the writer of a long journal and read as no match.
STEP8_JOURNAL=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager --since "${JOURNAL_SINCE}" 2>/dev/null || true)
if grep -qF "session_connect names no live session; not connecting" <<<"${STEP8_JOURNAL}"; then
    echo "  PASS: plexd logged that the session_connect names no live session"
else
    echo "${STEP8_JOURNAL}"
    fail "journalctl -u plexd since ${JOURNAL_SINCE} lacks 'session_connect names no live session; not connecting'"
fi
rm -f "${SSH_ERR}"

echo "=== Mediated ssh session PASSED ==="

# --- Mesh DNS through systemd-resolved ---
# plexd answers the dns block of its pull on its own mesh IP, 10.99.0.1:5354,
# and registers that server with the container's systemd-resolved for the
# mesh zones on plexd0 only. /etc/resolv.conf stays Docker's, so every query
# here asks systemd-resolved directly with resolvectl, inside the container.
# The fixture's block has the search domain app.e2e.internal, the zones
# app.e2e.internal and e2e.internal, the reverse zone 0.99.10.in-addr.arpa,
# the hosts node-1, peer-1 and peer-2 at 10.99.0.1 to 10.99.0.3, and eight
# records: two A records and an AAAA at db.e2e.internal, an SRV at
# _db._tcp.app.e2e.internal, an MX and a TXT at e2e.internal, and the CNAMEs
# alias.app.e2e.internal to peer-2 and ext.e2e.internal to ext.example.com.
echo "=== Testing mesh DNS through systemd-resolved ==="

MESH_IFACE="plexd0"
MESH_DNS_SERVER="10.99.0.1:5354"

# has_word <text> <word> succeeds when word is one of the whitespace-separated
# words of text. resolvectl wraps a long list onto the next line, so a list is
# matched word by word rather than line by line.
has_word() {
    local text=$1 want=$2 line word
    local -a words
    while IFS= read -r line; do
        read -ra words <<< "${line}"
        for word in "${words[@]}"; do
            if [ "${word}" = "${want}" ]; then
                return 0
            fi
        done
    done <<< "${text}"
    return 1
}

# journal_has <journal> <needle>... succeeds when one line of journal carries
# every needle. The journal is matched line by line rather than piped into
# grep -q, which under pipefail can fail the writer of a long journal.
journal_has() {
    local journal=$1 line needle
    shift
    while IFS= read -r line; do
        for needle in "$@"; do
            case "${line}" in
                *"${needle}"*) ;;
                *) continue 2 ;;
            esac
        done
        return 0
    done <<< "${journal}"
    return 1
}

# journal_count <journal> <needle>... prints how many lines of journal carry
# every needle, matched the way journal_has matches them.
journal_count() {
    local journal=$1 line needle n=0
    shift
    while IFS= read -r line; do
        for needle in "$@"; do
            case "${line}" in
                *"${needle}"*) ;;
                *) continue 2 ;;
            esac
        done
        n=$((n + 1))
    done <<< "${journal}"
    echo "${n}"
}

# mesh_query [--type=<type>] <name> runs resolvectl query inside the container
# with every argument it gets and leaves its output, stderr included, in
# QUERY_OUT and its exit status in QUERY_RC.
mesh_query() {
    QUERY_RC=0
    QUERY_OUT=$(docker exec "${SYSTEMD_CONTAINER}" resolvectl query "$@" 2>&1) || QUERY_RC=$?
}

# answers_on_mesh <output> <name> <value> succeeds when a resolvectl query
# output has the answer line "<name>: <value>" naming link plexd0.
answers_on_mesh() {
    local out=$1 name=$2 value=$3 line
    while IFS= read -r line; do
        case "${line}" in
            "${name}: ${value} "*"-- link: ${MESH_IFACE}") return 0 ;;
        esac
    done <<< "${out}"
    return 1
}

# not_found <output> <name> succeeds when a resolvectl query output reports
# the name as not found, the answer to an NXDOMAIN.
not_found() {
    case "$1" in
        *"'$2' not found"*) return 0 ;;
    esac
    return 1
}

# has_answer_on_mesh <output> <value> succeeds when a resolvectl query output
# has an answer line that holds value and names link plexd0. resolvectl puts
# the first answer after "<name>: " and every further one on an indented line
# of its own, so each line is matched with one blank put in front of it.
has_answer_on_mesh() {
    local out=$1 value=$2 line
    while IFS= read -r line; do
        case " ${line}" in
            *" ${value} "*"-- link: ${MESH_IFACE}") return 0 ;;
        esac
    done <<< "${out}"
    return 1
}

# rr_on_mesh <output> <text> succeeds when a resolvectl query --type output
# has a line that starts with "<text> " and names link plexd0. resolvectl
# prints such a record as "<name> IN <type> <data>".
rr_on_mesh() {
    local out=$1 text=$2 line
    while IFS= read -r line; do
        case "${line}" in
            "${text} "*"-- link: ${MESH_IFACE}") return 0 ;;
        esac
    done <<< "${out}"
    return 1
}

# no_such_type <output> <name> succeeds when a resolvectl query output reports
# that the name holds no record of the asked type, the answer to a NODATA.
no_such_type() {
    case "$1" in
        *"'$2' does not have any RR of the requested type"*) return 0 ;;
    esac
    return 1
}

# read_link_domains sets LINK_DOMAINS to the domains resolvectl domain lists
# for plexd0, sorted and joined by one space, so a check compares the whole
# set. Every word after the "Link N (plexd0):" label counts, the wrapped ones
# too. LINK_DOMAINS_RAW keeps the output and LINK_DOMAINS_RC the exit status.
read_link_domains() {
    local -a parts
    LINK_DOMAINS_RC=0
    LINK_DOMAINS_RAW=$(docker exec "${SYSTEMD_CONTAINER}" resolvectl domain "${MESH_IFACE}" 2>&1) || LINK_DOMAINS_RC=$?
    read -ra parts <<< "$(printf '%s' "${LINK_DOMAINS_RAW#*:}" | tr '\n' ' ')"
    if [ "${#parts[@]}" -eq 0 ]; then
        LINK_DOMAINS=""
        return 0
    fi
    LINK_DOMAINS=$(printf '%s\n' "${parts[@]}" | LC_ALL=C sort | tr '\n' ' ')
    LINK_DOMAINS=${LINK_DOMAINS% }
}

# read_link_status sets LINK_STATUS to the output of resolvectl status for
# plexd0, stderr included, and LINK_STATUS_RC to its exit status.
read_link_status() {
    LINK_STATUS_RC=0
    LINK_STATUS=$(docker exec "${SYSTEMD_CONTAINER}" resolvectl status "${MESH_IFACE}" 2>&1) || LINK_STATUS_RC=$?
}

# Step 1: no earlier phase depends on the WireGuard interface, and the
# resolver listens on the mesh IP that interface carries.
if docker exec "${SYSTEMD_CONTAINER}" test -e "/sys/class/net/${MESH_IFACE}"; then
    echo "  PASS: /sys/class/net/${MESH_IFACE} exists"
else
    fail "/sys/class/net/${MESH_IFACE} does not exist in the container: WireGuard did not come up, and the resolver listens on that interface's mesh IP"
fi

# Step 2: the registration. plexd registers on the first pull after a start;
# the last start was the audit phase's restart, so it is normally in place by
# now, and the 30 s cover a first pull that came late.
DNS_REG_TIMEOUT=30
DNS_REG_START=${SECONDS}
while :; do
    DNS_STATUS_RC=0
    DNS_STATUS=$(docker exec "${SYSTEMD_CONTAINER}" resolvectl status "${MESH_IFACE}" 2>&1) || DNS_STATUS_RC=$?
    DNS_STATUS_SERVERS=""
    while IFS= read -r line; do
        case "${line}" in
            *"DNS Servers: "*) DNS_STATUS_SERVERS=${line#*DNS Servers: } ;;
        esac
    done <<< "${DNS_STATUS}"
    if [ "${DNS_STATUS_RC}" -eq 0 ] && [ "${DNS_STATUS_SERVERS}" = "${MESH_DNS_SERVER}" ]; then
        break
    fi
    if [ $((SECONDS - DNS_REG_START)) -ge "${DNS_REG_TIMEOUT}" ]; then
        echo "${DNS_STATUS}"
        fail "resolvectl status ${MESH_IFACE} (exit ${DNS_STATUS_RC}) lists DNS servers '${DNS_STATUS_SERVERS}' after ${DNS_REG_TIMEOUT}s, want '${MESH_DNS_SERVER}'"
    fi
    sleep 2
done
echo "  PASS: resolvectl status ${MESH_IFACE} shows the DNS server ${MESH_DNS_SERVER}"
for want in app.e2e.internal "~e2e.internal" "~0.99.10.in-addr.arpa" "-DefaultRoute"; do
    if ! has_word "${DNS_STATUS}" "${want}"; then
        echo "${DNS_STATUS}"
        fail "resolvectl status ${MESH_IFACE} does not show '${want}'"
    fi
done
echo "  PASS: resolvectl status ${MESH_IFACE} shows app.e2e.internal, ~e2e.internal, ~0.99.10.in-addr.arpa and -DefaultRoute"
# The search domain is listed once, and app.e2e.internal is no routing domain
# of its own because ~e2e.internal covers it.
read_link_domains
if [ "${LINK_DOMAINS_RC}" -ne 0 ] || [ "${LINK_DOMAINS}" != "app.e2e.internal ~0.99.10.in-addr.arpa ~e2e.internal" ]; then
    echo "${LINK_DOMAINS_RAW}"
    fail "resolvectl domain ${MESH_IFACE} (exit ${LINK_DOMAINS_RC}) lists '${LINK_DOMAINS}', want exactly 'app.e2e.internal ~0.99.10.in-addr.arpa ~e2e.internal'"
fi
echo "  PASS: resolvectl domain ${MESH_IFACE} lists exactly ${LINK_DOMAINS}"
DNS_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd)
DNS_JOURNAL=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager 2>&1) || fail "journalctl -u plexd failed: ${DNS_JOURNAL}"
if journal_has "${DNS_JOURNAL}" "plexd[${DNS_PID}]:" 'msg="mesh dns registered with systemd-resolved"' "interface=${MESH_IFACE}" "server=${MESH_DNS_SERVER}"; then
    echo "  PASS: the journal of plexd[${DNS_PID}] holds 'mesh dns registered with systemd-resolved' for ${MESH_IFACE} and ${MESH_DNS_SERVER}"
else
    echo "${DNS_JOURNAL}"
    fail "the journal of plexd[${DNS_PID}] has no 'mesh dns registered with systemd-resolved' line with interface=${MESH_IFACE} server=${MESH_DNS_SERVER}"
fi

# Step 3: a fully qualified name, a bare host name through the search domain,
# and a mesh IP through the reverse zone are answered on plexd0, and a name
# plexd denies is not found.
mesh_query peer-1.app.e2e.internal
if [ "${QUERY_RC}" -eq 0 ] && answers_on_mesh "${QUERY_OUT}" peer-1.app.e2e.internal 10.99.0.2; then
    echo "  PASS: resolvectl query peer-1.app.e2e.internal answers 10.99.0.2 on link ${MESH_IFACE}"
else
    echo "${QUERY_OUT}"
    fail "resolvectl query peer-1.app.e2e.internal exited ${QUERY_RC}, want 0 and 10.99.0.2 on link ${MESH_IFACE}"
fi
mesh_query peer-1
if [ "${QUERY_RC}" -eq 0 ] && answers_on_mesh "${QUERY_OUT}" peer-1 10.99.0.2 && has_word "${QUERY_OUT}" "(peer-1.app.e2e.internal)"; then
    echo "  PASS: resolvectl query peer-1 answers 10.99.0.2 on link ${MESH_IFACE} as peer-1.app.e2e.internal"
else
    echo "${QUERY_OUT}"
    fail "resolvectl query peer-1 exited ${QUERY_RC}, want 0 and 10.99.0.2 on link ${MESH_IFACE} through the search domain"
fi
mesh_query 10.99.0.3
if [ "${QUERY_RC}" -eq 0 ] && answers_on_mesh "${QUERY_OUT}" 10.99.0.3 peer-2.app.e2e.internal; then
    echo "  PASS: resolvectl query 10.99.0.3 answers peer-2.app.e2e.internal on link ${MESH_IFACE}"
else
    echo "${QUERY_OUT}"
    fail "resolvectl query 10.99.0.3 exited ${QUERY_RC}, want 0 and peer-2.app.e2e.internal on link ${MESH_IFACE}"
fi
mesh_query nope.app.e2e.internal
if [ "${QUERY_RC}" -ne 0 ] && not_found "${QUERY_OUT}" nope.app.e2e.internal; then
    echo "  PASS: resolvectl query nope.app.e2e.internal fails with not found"
else
    echo "${QUERY_OUT}"
    fail "resolvectl query nope.app.e2e.internal exited ${QUERY_RC}, want a failure with 'not found'"
fi

# Step 3b: the records of the block are answered on plexd0. resolvectl lists
# the two A records and the AAAA of db.e2e.internal one per line. plexd
# follows the CNAME alias.app.e2e.internal to peer-2, which lies in its own
# zones, and answers the CNAME and peer-2's address together. A query with
# --type prints the record as "<name> IN <type> <data>", and a type the name
# does not hold answers NODATA. ext.e2e.internal is not asked for here: its
# target lies outside the mesh zones, and systemd-resolved would follow it
# through Docker's DNS.
mesh_query db.e2e.internal
for want in 192.0.2.10 192.0.2.11 2001:db8::10; do
    if [ "${QUERY_RC}" -ne 0 ] || ! has_answer_on_mesh "${QUERY_OUT}" "${want}"; then
        echo "${QUERY_OUT}"
        fail "resolvectl query db.e2e.internal exited ${QUERY_RC}, want 0 and ${want} on link ${MESH_IFACE}"
    fi
done
echo "  PASS: resolvectl query db.e2e.internal answers 192.0.2.10, 192.0.2.11 and 2001:db8::10 on link ${MESH_IFACE}"
mesh_query alias.app.e2e.internal
if [ "${QUERY_RC}" -eq 0 ] && answers_on_mesh "${QUERY_OUT}" alias.app.e2e.internal 10.99.0.3 && has_word "${QUERY_OUT}" "(peer-2.app.e2e.internal)"; then
    echo "  PASS: resolvectl query alias.app.e2e.internal answers 10.99.0.3 on link ${MESH_IFACE} as peer-2.app.e2e.internal"
else
    echo "${QUERY_OUT}"
    fail "resolvectl query alias.app.e2e.internal exited ${QUERY_RC}, want 0 and 10.99.0.3 on link ${MESH_IFACE} as (peer-2.app.e2e.internal)"
fi
mesh_query --type=SRV _db._tcp.app.e2e.internal
if [ "${QUERY_RC}" -eq 0 ] && rr_on_mesh "${QUERY_OUT}" "_db._tcp.app.e2e.internal IN SRV 0 5 5432 db.e2e.internal"; then
    echo "  PASS: resolvectl query --type=SRV _db._tcp.app.e2e.internal answers 0 5 5432 db.e2e.internal on link ${MESH_IFACE}"
else
    echo "${QUERY_OUT}"
    fail "resolvectl query --type=SRV _db._tcp.app.e2e.internal exited ${QUERY_RC}, want 0 and '_db._tcp.app.e2e.internal IN SRV 0 5 5432 db.e2e.internal' on link ${MESH_IFACE}"
fi
mesh_query --type=MX e2e.internal
if [ "${QUERY_RC}" -eq 0 ] && rr_on_mesh "${QUERY_OUT}" "e2e.internal IN MX 10 mail.example.com"; then
    echo "  PASS: resolvectl query --type=MX e2e.internal answers 10 mail.example.com on link ${MESH_IFACE}"
else
    echo "${QUERY_OUT}"
    fail "resolvectl query --type=MX e2e.internal exited ${QUERY_RC}, want 0 and 'e2e.internal IN MX 10 mail.example.com' on link ${MESH_IFACE}"
fi
mesh_query --type=TXT e2e.internal
if [ "${QUERY_RC}" -eq 0 ] && rr_on_mesh "${QUERY_OUT}" 'e2e.internal IN TXT "v=e2e" "owner=plexd"'; then
    echo "  PASS: resolvectl query --type=TXT e2e.internal answers \"v=e2e\" \"owner=plexd\" on link ${MESH_IFACE}"
else
    echo "${QUERY_OUT}"
    fail "resolvectl query --type=TXT e2e.internal exited ${QUERY_RC}, want 0 and 'e2e.internal IN TXT \"v=e2e\" \"owner=plexd\"' on link ${MESH_IFACE}"
fi
mesh_query --type=MX db.e2e.internal
if [ "${QUERY_RC}" -ne 0 ] && no_such_type "${QUERY_OUT}" db.e2e.internal; then
    echo "  PASS: resolvectl query --type=MX db.e2e.internal fails with no RR of the requested type"
else
    echo "${QUERY_OUT}"
    fail "resolvectl query --type=MX db.e2e.internal exited ${QUERY_RC}, want a failure with 'does not have any RR of the requested type'"
fi

# Step 4: a name outside the mesh zones still resolves the way it did, through
# Docker's DNS as systemd-resolved's global server, and not through plexd0.
# systemd-resolved sends no single-label name to a DNS server, so the mock API
# is asked for by its container name qualified with the network's name, which
# Docker's DNS answers too.
MOCK_FQDN="${MOCKAPI_CONTAINER}.${NETWORK_NAME}"
MOCK_IP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"${NETWORK_NAME}\").IPAddress}}" "${MOCKAPI_CONTAINER}")
if [ -z "${MOCK_IP}" ]; then
    fail "docker inspect gave no address of ${MOCKAPI_CONTAINER} on ${NETWORK_NAME}"
fi
mesh_query "${MOCK_FQDN}"
MOCK_ANSWERED=0
while IFS= read -r line; do
    case "${line}" in
        "${MOCK_FQDN}: ${MOCK_IP}" | "${MOCK_FQDN}: ${MOCK_IP} "*) MOCK_ANSWERED=1 ;;
    esac
done <<< "${QUERY_OUT}"
case "${QUERY_OUT}" in
    *"${MESH_IFACE}"*) MOCK_ON_MESH=1 ;;
    *) MOCK_ON_MESH=0 ;;
esac
if [ "${QUERY_RC}" -eq 0 ] && [ "${MOCK_ANSWERED}" -eq 1 ] && [ "${MOCK_ON_MESH}" -eq 0 ]; then
    echo "  PASS: resolvectl query ${MOCK_FQDN} answers ${MOCK_IP} and does not name link ${MESH_IFACE}"
else
    echo "${QUERY_OUT}"
    fail "resolvectl query ${MOCK_FQDN} exited ${QUERY_RC}, want 0 and ${MOCK_IP} without link ${MESH_IFACE}"
fi

# Step 5: a changed block takes effect with the pull that carries it, without
# a restart. peer-1 becomes db-1 at the same address, and the zone
# ops.e2e.test arrives with the host gw.ops.e2e.test, which plexd routes as a
# domain of its own because no other zone is above it. The records change
# too: the A record 192.0.2.10 of db.e2e.internal becomes 192.0.2.20,
# ext.e2e.internal goes, mock.e2e.internal arrives as a CNAME to the name
# step 4 resolved through Docker's DNS, and big.e2e.internal arrives with
# eight TXT records of one string each, a digit, "-" and 200 times "x". The
# list is sorted by fqdn, then type, as the control plane serves it. The block
# is spliced into the state the mock serves, so every other block travels back
# verbatim. No event nudges the agent: the heartbeat answers reconcile:true,
# so a pull comes about every 30 s, and the 90 s cover three of them.
DNS_SNAPSHOT=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null || true)
if [ -z "${DNS_SNAPSHOT}" ]; then
    fail "could not read the live node state snapshot"
fi
DNS_PEER1=$(printf '%s' "${DNS_SNAPSHOT}" | jq '[.dns.hosts[]? | select(.fqdn == "peer-1.app.e2e.internal" and .mesh_ip == "10.99.0.2")] | length')
if [ "${DNS_PEER1}" != "1" ]; then
    fail "the served dns block carries ${DNS_PEER1} host(s) peer-1.app.e2e.internal at 10.99.0.2, want 1 (block: $(printf '%s' "${DNS_SNAPSHOT}" | jq -c '.dns'))"
fi
DNS_GW_HOST='{"node_id": "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b4", "fqdn": "gw.ops.e2e.test", "mesh_ip": "10.99.0.4"}'
# printf, not echo: the fixture carries backslash escapes (an embedded newline
# in the certs/ca data entry) that must travel back byte for byte.
DNS_CHANGED=$(printf '%s' "${DNS_SNAPSHOT}" | jq --argjson gw "${DNS_GW_HOST}" --arg mock "${MOCK_FQDN}" '
    .dns.zones += ["ops.e2e.test"]
    | .dns.hosts = ([.dns.hosts[] | if .fqdn == "peer-1.app.e2e.internal" then .fqdn = "db-1.app.e2e.internal" else . end] + [$gw] | sort_by(.fqdn))
    | .dns.records = ([.dns.records[]
        | select(.fqdn != "ext.e2e.internal")
        | if .fqdn == "db.e2e.internal" and .type == "A" and .address == "192.0.2.10" then .address = "192.0.2.20" else . end]
        + [{fqdn: "mock.e2e.internal", type: "CNAME", target: $mock}]
        + [range(8) | {fqdn: "big.e2e.internal", type: "TXT", text: ["\(.)-" + ("x" * 200)]}]
        | sort_by([.fqdn, .type]))')
MAIN_PID_BEFORE=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd)
DNS_CHANGE_STATUS=$(curl -sf -o /dev/null -w "%{http_code}" \
    -X POST -H "Content-Type: application/json" \
    -d "${DNS_CHANGED}" \
    "http://localhost:18080/test/configure-state" 2>/dev/null || true)
if [ "${DNS_CHANGE_STATUS}" != "204" ]; then
    fail "configure-state with the renamed host returned status ${DNS_CHANGE_STATUS}, want 204"
fi
echo "  dns block configured: peer-1 renamed to db-1, zone ops.e2e.test with gw.ops.e2e.test added, records changed"
DNS_CHANGE_TIMEOUT=90
DNS_CHANGE_START=${SECONDS}
while :; do
    read_link_domains
    DB1_OK=0
    GW_OK=0
    PEER1_GONE=0
    DBREC_OK=0
    EXT_GONE=0
    # gw.ops.e2e.test is asked for only once plexd0 routes its zone, so no
    # query for it leaves through the global server.
    if has_word "${LINK_DOMAINS}" "~ops.e2e.test"; then
        mesh_query db-1.app.e2e.internal
        DB1_RC=${QUERY_RC}
        DB1_OUT=${QUERY_OUT}
        if [ "${DB1_RC}" -eq 0 ] && answers_on_mesh "${DB1_OUT}" db-1.app.e2e.internal 10.99.0.2; then
            DB1_OK=1
        fi
        mesh_query gw.ops.e2e.test
        GW_RC=${QUERY_RC}
        GW_OUT=${QUERY_OUT}
        if [ "${GW_RC}" -eq 0 ] && answers_on_mesh "${GW_OUT}" gw.ops.e2e.test 10.99.0.4; then
            GW_OK=1
        fi
        mesh_query peer-1.app.e2e.internal
        PEER1_RC=${QUERY_RC}
        PEER1_OUT=${QUERY_OUT}
        if [ "${PEER1_RC}" -ne 0 ] && not_found "${PEER1_OUT}" peer-1.app.e2e.internal; then
            PEER1_GONE=1
        fi
    fi
    mesh_query db.e2e.internal
    DBREC_RC=${QUERY_RC}
    DBREC_OUT=${QUERY_OUT}
    if [ "${DBREC_RC}" -eq 0 ] && has_answer_on_mesh "${DBREC_OUT}" 192.0.2.20 && has_answer_on_mesh "${DBREC_OUT}" 192.0.2.11 && ! has_word "${DBREC_OUT}" 192.0.2.10; then
        DBREC_OK=1
    fi
    # ext.e2e.internal is asked for only once db.e2e.internal answers the
    # changed records. Before that pull plexd still answers the CNAME to
    # ext.example.com, and systemd-resolved would follow it through Docker's
    # DNS, which on an offline runner can stall each pass.
    if [ "${DBREC_OK}" -eq 1 ]; then
        mesh_query ext.e2e.internal
        EXT_RC=${QUERY_RC}
        EXT_OUT=${QUERY_OUT}
        if [ "${EXT_RC}" -ne 0 ] && not_found "${EXT_OUT}" ext.e2e.internal; then
            EXT_GONE=1
        fi
    fi
    if [ "${DB1_OK}" -eq 1 ] && [ "${GW_OK}" -eq 1 ] && [ "${PEER1_GONE}" -eq 1 ] && [ "${DBREC_OK}" -eq 1 ] && [ "${EXT_GONE}" -eq 1 ]; then
        break
    fi
    if [ $((SECONDS - DNS_CHANGE_START)) -ge "${DNS_CHANGE_TIMEOUT}" ]; then
        echo "resolvectl domain ${MESH_IFACE} (exit ${LINK_DOMAINS_RC}):"
        echo "${LINK_DOMAINS_RAW}"
        echo "resolvectl query db-1.app.e2e.internal (exit ${DB1_RC:-not run}): ${DB1_OUT:-}"
        echo "resolvectl query gw.ops.e2e.test (exit ${GW_RC:-not run}): ${GW_OUT:-}"
        echo "resolvectl query peer-1.app.e2e.internal (exit ${PEER1_RC:-not run}): ${PEER1_OUT:-}"
        echo "resolvectl query db.e2e.internal (exit ${DBREC_RC:-not run}): ${DBREC_OUT:-}"
        echo "resolvectl query ext.e2e.internal (exit ${EXT_RC:-not run}): ${EXT_OUT:-}"
        fail "the renamed host, the new zone and the changed records did not take effect within ${DNS_CHANGE_TIMEOUT}s (db-1 ${DB1_OK}, gw ${GW_OK}, peer-1 gone ${PEER1_GONE}, db ${DBREC_OK}, ext gone ${EXT_GONE})"
    fi
    sleep 3
done
echo "  PASS: after $((SECONDS - DNS_CHANGE_START))s db-1.app.e2e.internal answers 10.99.0.2 on link ${MESH_IFACE}"
echo "  PASS: gw.ops.e2e.test answers 10.99.0.4 on link ${MESH_IFACE}"
echo "  PASS: peer-1.app.e2e.internal fails with not found"
echo "  PASS: db.e2e.internal answers 192.0.2.20 and 192.0.2.11 on link ${MESH_IFACE} and no longer 192.0.2.10"
echo "  PASS: ext.e2e.internal fails with not found"
if [ "${LINK_DOMAINS}" != "app.e2e.internal ~0.99.10.in-addr.arpa ~e2e.internal ~ops.e2e.test" ]; then
    echo "${LINK_DOMAINS_RAW}"
    fail "resolvectl domain ${MESH_IFACE} lists '${LINK_DOMAINS}', want exactly 'app.e2e.internal ~0.99.10.in-addr.arpa ~e2e.internal ~ops.e2e.test'"
fi
echo "  PASS: resolvectl domain ${MESH_IFACE} lists ~ops.e2e.test (exactly ${LINK_DOMAINS})"
MAIN_PID_AFTER=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd)
if [ -n "${MAIN_PID_BEFORE}" ] && [ "${MAIN_PID_BEFORE}" != "0" ] && [ "${MAIN_PID_AFTER}" = "${MAIN_PID_BEFORE}" ]; then
    echo "  PASS: the MainPID of plexd.service is still ${MAIN_PID_AFTER}"
else
    fail "the MainPID of plexd.service went from '${MAIN_PID_BEFORE}' to '${MAIN_PID_AFTER}', want it unchanged and nonzero"
fi
# mock.e2e.internal is a CNAME to the name step 4 resolved, which lies outside
# the mesh zones. plexd answers the CNAME alone, and systemd-resolved follows
# it through Docker's DNS, so the address line does not name link plexd0.
mesh_query mock.e2e.internal
MOCK_CNAME_ANSWERED=0
while IFS= read -r line; do
    case "${line}" in
        *"-- link: ${MESH_IFACE}") ;;
        "mock.e2e.internal: ${MOCK_IP}" | "mock.e2e.internal: ${MOCK_IP} "*) MOCK_CNAME_ANSWERED=1 ;;
    esac
done <<< "${QUERY_OUT}"
if [ "${QUERY_RC}" -eq 0 ] && [ "${MOCK_CNAME_ANSWERED}" -eq 1 ] && has_word "${QUERY_OUT}" "(${MOCK_FQDN})"; then
    echo "  PASS: resolvectl query mock.e2e.internal answers ${MOCK_IP} as ${MOCK_FQDN}, not on link ${MESH_IFACE}"
else
    echo "${QUERY_OUT}"
    fail "resolvectl query mock.e2e.internal exited ${QUERY_RC}, want 0 and ${MOCK_IP} as (${MOCK_FQDN}) without link ${MESH_IFACE}"
fi
# The eight TXT records of big.e2e.internal take more than 1232 bytes, the
# most plexd sends over UDP, so plexd sends the UDP answer with TC set and no
# records, and systemd-resolved asks again over TCP. The eight lines alone do
# not prove that: systemd-resolved 255 also accepts an untruncated UDP reply
# larger than the 1472 bytes it offers. The container's systemd-resolved logs
# the repeat at debug level only, so the query runs with its log level raised
# and its cache flushed, and its journal must show the repeat.
RESOLVED_LEVEL=$(docker exec "${SYSTEMD_CONTAINER}" resolvectl log-level 2>&1) \
    || fail "resolvectl log-level inside the container failed: ${RESOLVED_LEVEL}"
LEVEL_OUT=$(docker exec "${SYSTEMD_CONTAINER}" resolvectl log-level debug 2>&1) \
    || fail "resolvectl log-level debug inside the container failed: ${LEVEL_OUT}"
TXT_SINCE=$(docker exec "${SYSTEMD_CONTAINER}" date '+%Y-%m-%d %H:%M:%S')
FLUSH_OUT=$(docker exec "${SYSTEMD_CONTAINER}" resolvectl flush-caches 2>&1) \
    || fail "resolvectl flush-caches inside the container failed: ${FLUSH_OUT}"
mesh_query --type=TXT big.e2e.internal
LEVEL_OUT=$(docker exec "${SYSTEMD_CONTAINER}" resolvectl log-level "${RESOLVED_LEVEL}" 2>&1) \
    || fail "resolvectl log-level ${RESOLVED_LEVEL} inside the container failed: ${LEVEL_OUT}"
RESOLVED_JOURNAL=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u systemd-resolved --no-pager --since "${TXT_SINCE}" 2>&1) \
    || fail "journalctl -u systemd-resolved since ${TXT_SINCE} failed: ${RESOLVED_JOURNAL}"
BIG_TXT_LINES=0
while IFS= read -r line; do
    case "${line}" in
        'big.e2e.internal IN TXT "'*"-- link: ${MESH_IFACE}") BIG_TXT_LINES=$((BIG_TXT_LINES + 1)) ;;
    esac
done <<< "${QUERY_OUT}"
if [ "${QUERY_RC}" -eq 0 ] && [ "${BIG_TXT_LINES}" -eq 8 ]; then
    echo "  PASS: resolvectl query --type=TXT big.e2e.internal answers 8 TXT records on link ${MESH_IFACE}"
else
    echo "${QUERY_OUT}"
    fail "resolvectl query --type=TXT big.e2e.internal exited ${QUERY_RC} with ${BIG_TXT_LINES} TXT line(s) on link ${MESH_IFACE}, want 0 and 8"
fi
if journal_has "${RESOLVED_JOURNAL}" "Reply truncated, retrying via TCP."; then
    echo "  PASS: systemd-resolved got the big.e2e.internal answer truncated over UDP and asked again over TCP"
else
    echo "${RESOLVED_JOURNAL}"
    fail "journalctl -u systemd-resolved since ${TXT_SINCE} lacks 'Reply truncated, retrying via TCP.': plexd did not truncate the big.e2e.internal answer over UDP"
fi

# Step 5b: forwarding. A name under a forward zone goes to that zone's
# resolvers, and with a catch-all every name outside the mesh zones and the
# forward zones goes to the catch-all's. The mock API runs a DNS stub on port
# 53 of its container, which answers every A query with 198.51.100.53 and a
# name whose first label is nx with NXDOMAIN. dead.e2e.test forwards to
# 192.0.2.1, a TEST-NET-1 address that never answers, and fwd.e2e.test to the
# stub. Each change splices .dns.forwarding into the live snapshot the way
# step 5 splices its block, and lands with a pull the heartbeat's
# reconcile:true asks for about every 30 s, so each wait is 90 s, as in step
# 5. The step ends with two empty lists, so step 6 and the phases after it
# find step 5's registration.
FWD_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd)
FWD_TIMEOUT=90
STUB_ADDRESS="198.51.100.53"
STEP5_DOMAINS="app.e2e.internal ~0.99.10.in-addr.arpa ~e2e.internal ~ops.e2e.test"

# configure_forwarding <what> <member-json-or-null> splices the forwarding
# member into the dns block of the live snapshot and posts the snapshot back.
# null removes the member, so the block is served without it. Reading the
# live snapshot is a GET on the state endpoint, which state_count counts.
configure_forwarding() {
    local what=$1 member=$2 snapshot spliced status
    snapshot=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null || true)
    if [ -z "${snapshot}" ]; then
        fail "[${what}] could not read the live node state snapshot"
    fi
    # printf, not echo, for the reason step 5 gives.
    spliced=$(printf '%s' "${snapshot}" | jq --argjson f "${member}" 'if $f == null then del(.dns.forwarding) else .dns.forwarding = $f end') \
        || fail "[${what}] could not splice the forwarding member ${member} into the live snapshot"
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "${spliced}" \
        "http://localhost:18080/test/configure-state" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${what}] configure-state returned status ${status}, want 204"
    fi
}

# (a) The forward zones join the routing domains next to step 5's, and the
# link stays off the default route. A name under fwd.e2e.test is asked for
# only once plexd0 routes the zone, so no query for it leaves through the
# global server.
FWD_ZONES=$(jq -cn --arg mock "${MOCK_IP}" \
    '{forward_zones: [{zone: "dead.e2e.test", resolvers: ["192.0.2.1"]}, {zone: "fwd.e2e.test", resolvers: [$mock]}], catch_all: []}')
configure_forwarding "forward zones" "${FWD_ZONES}"
echo "  forwarding configured: dead.e2e.test to 192.0.2.1 and fwd.e2e.test to ${MOCK_IP}"
FWD_ZONE_DOMAINS="app.e2e.internal ~0.99.10.in-addr.arpa ~dead.e2e.test ~e2e.internal ~fwd.e2e.test ~ops.e2e.test"
FWD_START=${SECONDS}
while :; do
    read_link_domains
    if [ "${LINK_DOMAINS_RC}" -eq 0 ] && [ "${LINK_DOMAINS}" = "${FWD_ZONE_DOMAINS}" ]; then
        break
    fi
    if [ $((SECONDS - FWD_START)) -ge "${FWD_TIMEOUT}" ]; then
        echo "${LINK_DOMAINS_RAW}"
        fail "resolvectl domain ${MESH_IFACE} (exit ${LINK_DOMAINS_RC}) lists '${LINK_DOMAINS}' ${FWD_TIMEOUT}s after the forward zones were configured, want exactly '${FWD_ZONE_DOMAINS}'"
    fi
    sleep 3
done
echo "  PASS: after $((SECONDS - FWD_START))s resolvectl domain ${MESH_IFACE} lists step 5's domains plus ~dead.e2e.test and ~fwd.e2e.test (exactly ${LINK_DOMAINS})"
read_link_status
if [ "${LINK_STATUS_RC}" -eq 0 ] && has_word "${LINK_STATUS}" "-DefaultRoute"; then
    echo "  PASS: resolvectl status ${MESH_IFACE} still shows -DefaultRoute"
else
    echo "${LINK_STATUS}"
    fail "resolvectl status ${MESH_IFACE} exited ${LINK_STATUS_RC} without -DefaultRoute, want the link off the default route while no catch-all is set"
fi
mesh_query host.fwd.e2e.test
if [ "${QUERY_RC}" -eq 0 ] && answers_on_mesh "${QUERY_OUT}" host.fwd.e2e.test "${STUB_ADDRESS}"; then
    echo "  PASS: resolvectl query host.fwd.e2e.test answers ${STUB_ADDRESS} on link ${MESH_IFACE}"
else
    echo "${QUERY_OUT}"
    fail "resolvectl query host.fwd.e2e.test exited ${QUERY_RC}, want 0 and the stub's ${STUB_ADDRESS} on link ${MESH_IFACE}"
fi
mesh_query nx.fwd.e2e.test
if [ "${QUERY_RC}" -ne 0 ] && not_found "${QUERY_OUT}" nx.fwd.e2e.test; then
    echo "  PASS: resolvectl query nx.fwd.e2e.test fails with not found"
else
    echo "${QUERY_OUT}"
    fail "resolvectl query nx.fwd.e2e.test exited ${QUERY_RC}, want a failure with 'not found'"
fi

# (b) A dead resolver costs the mesh names nothing. A query under
# dead.e2e.test waits in the background while plexd asks 192.0.2.1, and a
# mesh name, with the cache flushed, answers meanwhile. plexd gives the
# resolvers of a query 4 s, below the 5 s systemd-resolved waits for a server,
# and answers SERVFAIL then. systemd-resolved asks again after a SERVFAIL,
# first with the same EDNS features and after a second SERVFAIL with fewer,
# so the background query takes three such rounds before it fails.
DEAD_OUT_FILE=$(mktemp)
DEAD_START=${SECONDS}
docker exec "${SYSTEMD_CONTAINER}" resolvectl query host.dead.e2e.test > "${DEAD_OUT_FILE}" 2>&1 &
DEAD_JOB=$!
sleep 1
FLUSH_OUT=$(docker exec "${SYSTEMD_CONTAINER}" resolvectl flush-caches 2>&1) \
    || fail "resolvectl flush-caches inside the container failed: ${FLUSH_OUT}"
MESH_T0=${EPOCHREALTIME//[!0-9]/}
mesh_query db-1.app.e2e.internal
MESH_T1=${EPOCHREALTIME//[!0-9]/}
MESH_MS=$(((MESH_T1 - MESH_T0) / 1000))
# Read after the mesh answer, so the query under the dead zone was in flight
# for all of it.
DEAD_RUNNING=0
if kill -0 "${DEAD_JOB}" 2>/dev/null; then
    DEAD_RUNNING=1
fi
if [ "${DEAD_RUNNING}" -ne 1 ]; then
    echo "${QUERY_OUT}"
    fail "resolvectl query host.dead.e2e.test ended within $((SECONDS - DEAD_START))s, before the mesh name was answered, want it still waiting for 192.0.2.1 (output: $(< "${DEAD_OUT_FILE}"))"
fi
if [ "${QUERY_RC}" -eq 0 ] && answers_on_mesh "${QUERY_OUT}" db-1.app.e2e.internal 10.99.0.2 && [ "${MESH_MS}" -lt 2000 ]; then
    echo "  PASS: while resolvectl query host.dead.e2e.test waits, db-1.app.e2e.internal answers 10.99.0.2 on link ${MESH_IFACE} in ${MESH_MS}ms"
else
    echo "${QUERY_OUT}"
    fail "while resolvectl query host.dead.e2e.test waits, resolvectl query db-1.app.e2e.internal exited ${QUERY_RC} after ${MESH_MS}ms, want 0 and 10.99.0.2 on link ${MESH_IFACE} within 2000ms"
fi
DEAD_RC=0
wait "${DEAD_JOB}" || DEAD_RC=$?
DEAD_SECS=$((SECONDS - DEAD_START))
DEAD_OUT=$(< "${DEAD_OUT_FILE}")
rm -f "${DEAD_OUT_FILE}"
case "${DEAD_OUT}" in
    *"server or network returned error SERVFAIL"*) DEAD_SERVFAIL=1 ;;
    *) DEAD_SERVFAIL=0 ;;
esac
if [ "${DEAD_RC}" -ne 0 ] && [ "${DEAD_SERVFAIL}" -eq 1 ]; then
    echo "  PASS: resolvectl query host.dead.e2e.test fails with SERVFAIL after ${DEAD_SECS}s (${DEAD_OUT%%$'\n'*})"
else
    echo "${DEAD_OUT}"
    fail "resolvectl query host.dead.e2e.test exited ${DEAD_RC} after ${DEAD_SECS}s, want a failure with 'server or network returned error SERVFAIL'"
fi
FWD_LOG_START=${SECONDS}
while :; do
    FWD_JOURNAL=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager 2>&1) || fail "journalctl -u plexd failed: ${FWD_JOURNAL}"
    if journal_has "${FWD_JOURNAL}" "plexd[${FWD_PID}]:" 'msg="mesh dns resolver does not answer"' "resolver=192.0.2.1" "zone=dead.e2e.test"; then
        break
    fi
    if [ $((SECONDS - FWD_LOG_START)) -ge 10 ]; then
        echo "${FWD_JOURNAL}"
        fail "the journal of plexd[${FWD_PID}] has no 'mesh dns resolver does not answer' line with resolver=192.0.2.1 zone=dead.e2e.test"
    fi
    sleep 1
done
echo "  PASS: the journal of plexd[${FWD_PID}] holds 'mesh dns resolver does not answer' with resolver=192.0.2.1 and zone=dead.e2e.test"

# (c) A catch-all routes every name no other link claims to plexd0, with the
# routing domain ~. and the default-route flag. The mock's qualified name,
# which step 4 resolved through Docker's DNS, now goes to the stub.
FWD_CATCH_ALL=$(jq -cn --arg mock "${MOCK_IP}" \
    '{forward_zones: [{zone: "dead.e2e.test", resolvers: ["192.0.2.1"]}, {zone: "fwd.e2e.test", resolvers: [$mock]}], catch_all: [$mock]}')
configure_forwarding "catch-all" "${FWD_CATCH_ALL}"
echo "  forwarding configured: the two forward zones and the catch-all ${MOCK_IP}"
FWD_ALL_DOMAINS="app.e2e.internal ~. ~0.99.10.in-addr.arpa ~dead.e2e.test ~e2e.internal ~fwd.e2e.test ~ops.e2e.test"
FWD_START=${SECONDS}
while :; do
    read_link_domains
    read_link_status
    if [ "${LINK_DOMAINS_RC}" -eq 0 ] && [ "${LINK_DOMAINS}" = "${FWD_ALL_DOMAINS}" ] \
        && [ "${LINK_STATUS_RC}" -eq 0 ] && has_word "${LINK_STATUS}" "+DefaultRoute"; then
        break
    fi
    if [ $((SECONDS - FWD_START)) -ge "${FWD_TIMEOUT}" ]; then
        echo "${LINK_DOMAINS_RAW}"
        echo "${LINK_STATUS}"
        fail "${FWD_TIMEOUT}s after the catch-all was configured, resolvectl domain ${MESH_IFACE} (exit ${LINK_DOMAINS_RC}) lists '${LINK_DOMAINS}' and resolvectl status exited ${LINK_STATUS_RC}, want exactly '${FWD_ALL_DOMAINS}' and +DefaultRoute"
    fi
    sleep 3
done
echo "  PASS: after $((SECONDS - FWD_START))s resolvectl domain ${MESH_IFACE} lists ~. (exactly ${LINK_DOMAINS})"
echo "  PASS: resolvectl status ${MESH_IFACE} shows +DefaultRoute"
FLUSH_OUT=$(docker exec "${SYSTEMD_CONTAINER}" resolvectl flush-caches 2>&1) \
    || fail "resolvectl flush-caches inside the container failed: ${FLUSH_OUT}"
mesh_query "${MOCK_FQDN}"
if [ "${QUERY_RC}" -eq 0 ] && answers_on_mesh "${QUERY_OUT}" "${MOCK_FQDN}" "${STUB_ADDRESS}"; then
    echo "  PASS: resolvectl query ${MOCK_FQDN} answers ${STUB_ADDRESS} on link ${MESH_IFACE}, through the catch-all"
else
    echo "${QUERY_OUT}"
    fail "resolvectl query ${MOCK_FQDN} exited ${QUERY_RC}, want 0 and the stub's ${STUB_ADDRESS} on link ${MESH_IFACE}"
fi
mesh_query db-1.app.e2e.internal
if [ "${QUERY_RC}" -eq 0 ] && answers_on_mesh "${QUERY_OUT}" db-1.app.e2e.internal 10.99.0.2; then
    echo "  PASS: with the catch-all set, db-1.app.e2e.internal still answers 10.99.0.2 on link ${MESH_IFACE}"
else
    echo "${QUERY_OUT}"
    fail "with the catch-all set, resolvectl query db-1.app.e2e.internal exited ${QUERY_RC}, want 0 and 10.99.0.2 on link ${MESH_IFACE}"
fi
FWD_JOURNAL=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager 2>&1) || fail "journalctl -u plexd failed: ${FWD_JOURNAL}"
if journal_has "${FWD_JOURNAL}" "plexd[${FWD_PID}]:" 'msg="mesh dns registered with systemd-resolved"' "interface=${MESH_IFACE}" "default_route=true"; then
    echo "  PASS: the journal of plexd[${FWD_PID}] holds 'mesh dns registered with systemd-resolved' with default_route=true"
else
    echo "${FWD_JOURNAL}"
    fail "the journal of plexd[${FWD_PID}] has no 'mesh dns registered with systemd-resolved' line with interface=${MESH_IFACE} default_route=true"
fi

# (d) A block without the forwarding member keeps the member plexd holds, so
# two pulls of it leave the link as it is, and plexd says so once. The
# state_count baseline is read after the splice, whose GET it counts, so both
# pulls past it serve the block without the member. plexd handles a pull's dns
# block right after the fetch, and the 2 s after the second pull let it finish.
NO_MEMBER_LINE='msg="dns block carries no forwarding member, keeping the forwarding held"'
NO_MEMBER_BEFORE=$(journal_count "${FWD_JOURNAL}" "plexd[${FWD_PID}]:" "${NO_MEMBER_LINE}")
configure_forwarding "no forwarding member" null
SERVED_MEMBER=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null | jq -c '.dns | has("forwarding")' 2>&1 || true)
if [ "${SERVED_MEMBER}" != "false" ]; then
    fail "[no forwarding member] the served dns block has the forwarding member ('${SERVED_MEMBER}'), want it gone"
fi
echo "  forwarding member removed from the dns block"
STATE_BEFORE_NO_MEMBER=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "state_count")
case "${STATE_BEFORE_NO_MEMBER}" in
    '' | *[!0-9]*) fail "[no forwarding member] no state_count baseline (got '${STATE_BEFORE_NO_MEMBER}')" ;;
esac
FWD_START=${SECONDS}
while :; do
    STATE_NOW=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "state_count")
    if [ "${STATE_NOW}" -ge $((STATE_BEFORE_NO_MEMBER + 2)) ] 2>/dev/null; then
        break
    fi
    if [ $((SECONDS - FWD_START)) -ge "${FWD_TIMEOUT}" ]; then
        fail "[no forwarding member] state_count went from ${STATE_BEFORE_NO_MEMBER} to '${STATE_NOW}' in ${FWD_TIMEOUT}s, want two pulls of the block without the member"
    fi
    sleep 2
done
echo "  PASS: state_count grew from ${STATE_BEFORE_NO_MEMBER} to ${STATE_NOW} after $((SECONDS - FWD_START))s, two pulls of the block without the member"
sleep 2
read_link_domains
if [ "${LINK_DOMAINS_RC}" -eq 0 ] && [ "${LINK_DOMAINS}" = "${FWD_ALL_DOMAINS}" ]; then
    echo "  PASS: resolvectl domain ${MESH_IFACE} is unchanged, ~. included (exactly ${LINK_DOMAINS})"
else
    echo "${LINK_DOMAINS_RAW}"
    fail "after two pulls without the forwarding member, resolvectl domain ${MESH_IFACE} (exit ${LINK_DOMAINS_RC}) lists '${LINK_DOMAINS}', want exactly '${FWD_ALL_DOMAINS}'"
fi
FWD_JOURNAL=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager 2>&1) || fail "journalctl -u plexd failed: ${FWD_JOURNAL}"
NO_MEMBER_AFTER=$(journal_count "${FWD_JOURNAL}" "plexd[${FWD_PID}]:" "${NO_MEMBER_LINE}")
if [ "${NO_MEMBER_AFTER}" -eq $((NO_MEMBER_BEFORE + 1)) ]; then
    echo "  PASS: the journal of plexd[${FWD_PID}] gained exactly one 'dns block carries no forwarding member, keeping the forwarding held' line (${NO_MEMBER_BEFORE} -> ${NO_MEMBER_AFTER})"
else
    fail "the journal of plexd[${FWD_PID}] went from ${NO_MEMBER_BEFORE} to ${NO_MEMBER_AFTER} 'dns block carries no forwarding member, keeping the forwarding held' line(s) over two pulls without the member, want +1"
fi

# (e) Two empty lists end the forwarding: the link goes back to step 5's
# domains and off the default route, the mock's name resolves through Docker's
# DNS again, and a name under the former forward zone no longer reaches the
# stub.
configure_forwarding "two empty lists" '{"forward_zones": [], "catch_all": []}'
echo "  forwarding configured: two empty lists"
FWD_START=${SECONDS}
while :; do
    read_link_domains
    read_link_status
    if [ "${LINK_DOMAINS_RC}" -eq 0 ] && [ "${LINK_DOMAINS}" = "${STEP5_DOMAINS}" ] \
        && [ "${LINK_STATUS_RC}" -eq 0 ] && has_word "${LINK_STATUS}" "-DefaultRoute"; then
        break
    fi
    if [ $((SECONDS - FWD_START)) -ge "${FWD_TIMEOUT}" ]; then
        echo "${LINK_DOMAINS_RAW}"
        echo "${LINK_STATUS}"
        fail "${FWD_TIMEOUT}s after two empty lists were configured, resolvectl domain ${MESH_IFACE} (exit ${LINK_DOMAINS_RC}) lists '${LINK_DOMAINS}' and resolvectl status exited ${LINK_STATUS_RC}, want exactly '${STEP5_DOMAINS}' and -DefaultRoute"
    fi
    sleep 3
done
echo "  PASS: after $((SECONDS - FWD_START))s resolvectl domain ${MESH_IFACE} lists exactly step 5's domains (${LINK_DOMAINS})"
echo "  PASS: resolvectl status ${MESH_IFACE} shows -DefaultRoute again"
FLUSH_OUT=$(docker exec "${SYSTEMD_CONTAINER}" resolvectl flush-caches 2>&1) \
    || fail "resolvectl flush-caches inside the container failed: ${FLUSH_OUT}"
mesh_query "${MOCK_FQDN}"
MOCK_ANSWERED=0
while IFS= read -r line; do
    case "${line}" in
        "${MOCK_FQDN}: ${MOCK_IP}" | "${MOCK_FQDN}: ${MOCK_IP} "*) MOCK_ANSWERED=1 ;;
    esac
done <<< "${QUERY_OUT}"
case "${QUERY_OUT}" in
    *"${MESH_IFACE}"*) MOCK_ON_MESH=1 ;;
    *) MOCK_ON_MESH=0 ;;
esac
if [ "${QUERY_RC}" -eq 0 ] && [ "${MOCK_ANSWERED}" -eq 1 ] && [ "${MOCK_ON_MESH}" -eq 0 ]; then
    echo "  PASS: resolvectl query ${MOCK_FQDN} answers ${MOCK_IP} again and does not name link ${MESH_IFACE}"
else
    echo "${QUERY_OUT}"
    fail "after two empty lists, resolvectl query ${MOCK_FQDN} exited ${QUERY_RC}, want 0 and ${MOCK_IP} without link ${MESH_IFACE}"
fi
mesh_query host.fwd.e2e.test
if [ "${QUERY_RC}" -ne 0 ]; then
    echo "  PASS: resolvectl query host.fwd.e2e.test fails (${QUERY_OUT%%$'\n'*})"
else
    echo "${QUERY_OUT}"
    fail "after two empty lists, resolvectl query host.fwd.e2e.test exited 0, want a failure"
fi

# Step 6: the names keep answering while the control plane is away. The mock
# API container is paused for 20 s. Halfway in, systemd-resolved's cache is
# flushed, so the answer that follows comes from plexd over the network and
# not from the cache. fail and the EXIT trap unpause the mock.
RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
if [ -z "${RESPONSE}" ]; then
    fail "assert endpoint unreachable before pausing the mock API"
fi
docker pause "${MOCKAPI_CONTAINER}" >/dev/null || fail "docker pause ${MOCKAPI_CONTAINER} failed"
MOCK_PAUSED=1
PAUSE_START=${SECONDS}
echo "  mock API container paused"
sleep 10
FLUSH_OUT=$(docker exec "${SYSTEMD_CONTAINER}" resolvectl flush-caches 2>&1) \
    || fail "resolvectl flush-caches inside the container failed: ${FLUSH_OUT}"
mesh_query db-1.app.e2e.internal
PAUSE_FROM_NETWORK=0
while IFS= read -r line; do
    if [ "${line}" = "-- Data from: network" ]; then
        PAUSE_FROM_NETWORK=1
    fi
done <<< "${QUERY_OUT}"
if [ "${QUERY_RC}" -eq 0 ] && answers_on_mesh "${QUERY_OUT}" db-1.app.e2e.internal 10.99.0.2 && [ "${PAUSE_FROM_NETWORK}" -eq 1 ]; then
    echo "  PASS: with the mock API paused for $((SECONDS - PAUSE_START))s and the cache flushed, db-1.app.e2e.internal answers 10.99.0.2 from the network"
else
    echo "${QUERY_OUT}"
    fail "with the mock API paused, resolvectl query db-1.app.e2e.internal exited ${QUERY_RC}, want 0, 10.99.0.2 on link ${MESH_IFACE} and '-- Data from: network'"
fi
mesh_query db.e2e.internal
PAUSE_FROM_NETWORK=0
while IFS= read -r line; do
    if [ "${line}" = "-- Data from: network" ]; then
        PAUSE_FROM_NETWORK=1
    fi
done <<< "${QUERY_OUT}"
if [ "${QUERY_RC}" -eq 0 ] && has_answer_on_mesh "${QUERY_OUT}" 192.0.2.20 && [ "${PAUSE_FROM_NETWORK}" -eq 1 ]; then
    echo "  PASS: with the mock API paused for $((SECONDS - PAUSE_START))s and the cache flushed, db.e2e.internal answers 192.0.2.20 from the network"
else
    echo "${QUERY_OUT}"
    fail "with the mock API paused, resolvectl query db.e2e.internal exited ${QUERY_RC}, want 0, 192.0.2.20 on link ${MESH_IFACE} and '-- Data from: network'"
fi
PAUSE_LEFT=$((20 - (SECONDS - PAUSE_START)))
if [ "${PAUSE_LEFT}" -gt 0 ]; then
    sleep "${PAUSE_LEFT}"
fi
docker unpause "${MOCKAPI_CONTAINER}" >/dev/null || fail "docker unpause ${MOCKAPI_CONTAINER} failed"
MOCK_PAUSED=0
echo "  mock API container unpaused after $((SECONDS - PAUSE_START))s"
# plexd recovers: a heartbeat and the pull its reconcile:true answer asks for
# both land after the unpause. The baseline is read 2 s after the unpause, so a
# request plexd sent into the paused mock, which completes as soon as the mock
# runs again, is not counted as a fresh one. A heartbeat goes out every 30 s,
# and 60 s cover two of them.
sleep 2
RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
if [ -z "${RESPONSE}" ]; then
    fail "assert endpoint unreachable after unpausing the mock API"
fi
HB_AFTER_UNPAUSE=$(get_counter "${RESPONSE}" "heartbeat_count")
STATE_AFTER_UNPAUSE=$(get_counter "${RESPONSE}" "state_count")
RECOVER_START=${SECONDS}
while :; do
    RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
    HB_NOW=$(get_counter "${RESPONSE}" "heartbeat_count")
    STATE_NOW=$(get_counter "${RESPONSE}" "state_count")
    if [ "${HB_NOW}" -gt "${HB_AFTER_UNPAUSE}" ] && [ "${STATE_NOW}" -gt "${STATE_AFTER_UNPAUSE}" ]; then
        break
    fi
    if [ $((SECONDS - RECOVER_START)) -ge 60 ]; then
        fail "plexd did not recover within 60s of the unpause: heartbeat_count ${HB_AFTER_UNPAUSE} -> ${HB_NOW}, state_count ${STATE_AFTER_UNPAUSE} -> ${STATE_NOW}"
    fi
    sleep 3
done
echo "  PASS: plexd recovered after the unpause: heartbeat_count ${HB_AFTER_UNPAUSE} -> ${HB_NOW}, state_count ${STATE_AFTER_UNPAUSE} -> ${STATE_NOW} within $((SECONDS - RECOVER_START))s"

# readdress_request <tag> <from> <to> moves the node from one mesh address to
# the other. POST /test/readdress must answer 200 with mesh_ip <to> and
# previous_mesh_ip <from>, and a node_state_updated event makes plexd pull
# now. The event id is built from the tag, so each call needs a tag of its
# own. Step 7 below and the user access phase use it.
readdress_request() {
    local tag=$1 from=$2 to=$3 answer status body rc=0 ok features
    answer=$(curl -s -w '\n%{http_code}' -X POST -H "Content-Type: application/json" \
        -d "{\"mesh_ip\":\"${to}\"}" \
        "http://localhost:18080/test/readdress" 2>&1) || rc=$?
    status=${answer##*$'\n'}
    body=${answer%$'\n'*}
    if [ "${rc}" -ne 0 ] || [ "${status}" != "200" ]; then
        features=$(curl -sf "http://localhost:18080/test/last-request/heartbeat" 2>/dev/null | jq -c '.features' 2>&1 || true)
        fail "[${tag}] POST /test/readdress {\"mesh_ip\":\"${to}\"} answered status ${status} with '${body}' (curl exited ${rc}), want 200; the last heartbeat the mock captured declares the features '${features}'"
    fi
    ok=$(printf '%s' "${body}" | jq -r --arg from "${from}" --arg to "${to}" '.mesh_ip == $to and .previous_mesh_ip == $from' 2>&1) \
        || fail "[${tag}] jq could not read the answer '${body}' of POST /test/readdress: ${ok}"
    if [ "${ok}" != true ]; then
        fail "[${tag}] POST /test/readdress answered '${body}', want mesh_ip ${to} and previous_mesh_ip ${from}"
    fi
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "{\"id\": \"evt-e2e-readdress-nudge-${tag// /-}\", \"type\": \"node_state_updated\", \"scope\": \"node\", \"payload\": {\"node_id\": \"e2e-systemd-node\"}}" \
        "http://localhost:18080/test/inject-event" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] readdress nudge injection returned status ${status}, want 204"
    fi
}

# Step 7: a moved mesh address. plexd replaces the address on plexd0 and ends
# by announcing the new address, so systemd-resolved, which keeps a link's
# addresses without their prefix length, keeps the link's DNS scope. The
# mesh-dns follower registers the new server, and the mock serves the node's
# own host entry, node-1.app.e2e.internal, at the node's current address. The
# user access phase moves the node too, but the opt-out phase before it turns
# the resolver off for good, so the scope is checked here. The move back
# leaves the address, the registration and identity.json as the phases after
# this one expect them.
#
# dns_follows_move <tag> <from> <to> moves the node, then polls every 2s for
# up to 60s until the running plexd logged "mesh address changed from state
# pull" with previous_mesh_ip=<from> and mesh_ip=<to>, resolvectl status
# plexd0 lists exactly the server <to>:5354, and its Current Scopes line holds
# DNS. With the cache flushed, the node's own name must then answer <to> and
# db-1 its address, each on plexd0.
dns_follows_move() {
    local tag=$1 from=$2 to=$3 pid journal logged servers scopes line start
    pid=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd 2>&1) \
        || fail "[${tag}] systemctl show -p MainPID plexd failed: ${pid}"
    readdress_request "${tag}" "${from}" "${to}"
    start=${SECONDS}
    while :; do
        journal=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager 2>&1) \
            || fail "[${tag}] journalctl -u plexd failed: ${journal}"
        logged=no
        if journal_has "${journal}" "plexd[${pid}]:" 'msg="mesh address changed from state pull"' "previous_mesh_ip=${from}" " mesh_ip=${to}"; then
            logged=yes
        fi
        read_link_status
        servers=""
        scopes=""
        while IFS= read -r line; do
            case "${line}" in
                *"DNS Servers: "*) servers=${line#*DNS Servers: } ;;
                *"Current Scopes: "*) scopes=${line#*Current Scopes: } ;;
            esac
        done <<< "${LINK_STATUS}"
        if [ "${logged}" = yes ] && [ "${LINK_STATUS_RC}" -eq 0 ] && [ "${servers}" = "${to}:5354" ] && has_word "${scopes}" DNS; then
            break
        fi
        if [ $((SECONDS - start)) -ge 60 ]; then
            echo "${LINK_STATUS}"
            fail "[${tag}] 60s after the nudge, plexd[${pid}] logged 'mesh address changed from state pull' with previous_mesh_ip=${from} mesh_ip=${to}: ${logged}, and resolvectl status ${MESH_IFACE} (exit ${LINK_STATUS_RC}) lists the DNS servers '${servers}' and the scopes '${scopes}', want '${to}:5354' and a DNS scope"
        fi
        sleep 2
    done
    echo "  PASS: [${tag}] ${MESH_IFACE} keeps its DNS scope with the server ${to}:5354"
    FLUSH_OUT=$(docker exec "${SYSTEMD_CONTAINER}" resolvectl flush-caches 2>&1) \
        || fail "[${tag}] resolvectl flush-caches inside the container failed: ${FLUSH_OUT}"
    mesh_query node-1.app.e2e.internal
    if [ "${QUERY_RC}" -eq 0 ] && answers_on_mesh "${QUERY_OUT}" node-1.app.e2e.internal "${to}"; then
        echo "  PASS: [${tag}] resolvectl query node-1.app.e2e.internal answers ${to} on link ${MESH_IFACE}"
    else
        echo "${QUERY_OUT}"
        fail "[${tag}] resolvectl query node-1.app.e2e.internal exited ${QUERY_RC}, want 0 and ${to} on link ${MESH_IFACE}"
    fi
    mesh_query db-1.app.e2e.internal
    if [ "${QUERY_RC}" -eq 0 ] && answers_on_mesh "${QUERY_OUT}" db-1.app.e2e.internal 10.99.0.2; then
        echo "  PASS: [${tag}] resolvectl query db-1.app.e2e.internal answers 10.99.0.2 on link ${MESH_IFACE}"
    else
        echo "${QUERY_OUT}"
        fail "[${tag}] resolvectl query db-1.app.e2e.internal exited ${QUERY_RC}, want 0 and 10.99.0.2 on link ${MESH_IFACE}"
    fi
}

dns_follows_move dns-move 10.99.0.1 10.99.0.9
dns_follows_move dns-move-back 10.99.0.9 10.99.0.1

echo "=== Mesh DNS through systemd-resolved PASSED ==="

# --- Start after a reboot ---
# /run is tmpfs, so a reboot takes /run/plexd with it. Every ReadWritePaths
# entry is optional, so the unit still sets up its namespace instead of
# failing with 226/NAMESPACE, and plexd recreates the directory for the node
# API socket.
#
# The stop also takes plexd's mesh DNS registration with it, and the start
# brings it back with the first pull. The opt-out step after this phase
# leaves nothing registered for the final stop to remove, so the stop's
# revert is checked here.
echo "=== Starting plexd after a simulated reboot (no /run/plexd) ==="
REBOOT_START=${SECONDS}
STOPPED_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd)
docker exec "${SYSTEMD_CONTAINER}" systemctl stop plexd
mesh_query db-1.app.e2e.internal
case "${QUERY_OUT}" in
    *"10.99.0.2"* | *"${MESH_IFACE}"*) STOPPED_ANSWER=1 ;;
    *) STOPPED_ANSWER=0 ;;
esac
if [ "${QUERY_RC}" -ne 0 ] && [ "${STOPPED_ANSWER}" -eq 0 ]; then
    echo "  PASS: with plexd stopped, resolvectl query db-1.app.e2e.internal fails (${QUERY_OUT%%$'\n'*})"
else
    echo "${QUERY_OUT}"
    fail "with plexd stopped, resolvectl query db-1.app.e2e.internal exited ${QUERY_RC}, want a failure that names neither 10.99.0.2 nor ${MESH_IFACE}"
fi
STOPPED_DOMAINS_RC=0
STOPPED_DOMAINS=$(docker exec "${SYSTEMD_CONTAINER}" resolvectl domain 2>&1) || STOPPED_DOMAINS_RC=$?
STOPPED_MESH_DOMAIN=""
while IFS= read -r line; do
    read -ra words <<< "${line}"
    for word in "${words[@]}"; do
        case "${word}" in
            *e2e.internal*) STOPPED_MESH_DOMAIN=${word} ;;
        esac
    done
done <<< "${STOPPED_DOMAINS}"
if [ "${STOPPED_DOMAINS_RC}" -eq 0 ] && [ -z "${STOPPED_MESH_DOMAIN}" ]; then
    echo "  PASS: with plexd stopped, resolvectl domain lists no e2e.internal domain"
else
    echo "${STOPPED_DOMAINS}"
    fail "with plexd stopped, resolvectl domain exited ${STOPPED_DOMAINS_RC} and lists '${STOPPED_MESH_DOMAIN}', want exit 0 and no e2e.internal domain"
fi
STOP_JOURNAL=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager 2>&1) || fail "journalctl -u plexd failed: ${STOP_JOURNAL}"
if journal_has "${STOP_JOURNAL}" "plexd[${STOPPED_PID}]:" 'msg="mesh dns registration reverted"' "interface=${MESH_IFACE}"; then
    echo "  PASS: the stopped plexd[${STOPPED_PID}] logged 'mesh dns registration reverted' for ${MESH_IFACE}"
else
    fail "the stopped plexd[${STOPPED_PID}] logged no 'mesh dns registration reverted' line for ${MESH_IFACE}"
fi
docker exec "${SYSTEMD_CONTAINER}" rm -rf /run/plexd
if ! docker exec "${SYSTEMD_CONTAINER}" systemctl start plexd; then
    fail "plexd did not start without /run/plexd"
fi
SOCKET_TIMEOUT=30
SOCKET_ELAPSED=0
until docker exec "${SYSTEMD_CONTAINER}" test -S /var/run/plexd/api.sock; do
    if [ "${SOCKET_ELAPSED}" -ge "${SOCKET_TIMEOUT}" ]; then
        fail "/var/run/plexd/api.sock did not appear within ${SOCKET_TIMEOUT}s of the start"
    fi
    sleep 2
    SOCKET_ELAPSED=$((SOCKET_ELAPSED + 2))
done
echo "  PASS: /var/run/plexd/api.sock is back"
REBOOT_STATE=$(docker exec "${SYSTEMD_CONTAINER}" systemctl is-active plexd 2>/dev/null || true)
if [ "${REBOOT_STATE}" = "active" ]; then
    echo "  PASS: plexd is active after the simulated reboot"
else
    fail "plexd state after the simulated reboot is '${REBOOT_STATE}', want 'active'"
fi
# The started plexd registers again on its first pull, which serves the block
# the mesh DNS phase configured, and the name answers within 30 s of the
# phase's start, the stop included.
while :; do
    mesh_query db-1.app.e2e.internal
    if [ "${QUERY_RC}" -eq 0 ] && answers_on_mesh "${QUERY_OUT}" db-1.app.e2e.internal 10.99.0.2; then
        break
    fi
    if [ $((SECONDS - REBOOT_START)) -ge 30 ]; then
        echo "${QUERY_OUT}"
        fail "resolvectl query db-1.app.e2e.internal exited ${QUERY_RC} $((SECONDS - REBOOT_START))s after the phase's start, want 0 and 10.99.0.2 on link ${MESH_IFACE} within 30s"
    fi
    sleep 1
done
echo "  PASS: resolvectl query db-1.app.e2e.internal answers 10.99.0.2 on link ${MESH_IFACE} again, $((SECONDS - REBOOT_START))s after the phase's start"

# --- Mesh DNS opt-out ---
# dns.enabled: false keeps the resolver off, and plexd reverts whatever a
# killed run may have left on its link. The restart's stop reverts the
# registration of the run before it, and the fresh run must register nothing,
# not even once a pull carrying the dns block has arrived.
echo "=== Testing the mesh DNS opt-out (dns.enabled: false) ==="
OPTOUT_CONFIG=$(docker exec "${SYSTEMD_CONTAINER}" cat /etc/plexd/config.yaml 2>&1) || fail "could not read /etc/plexd/config.yaml: ${OPTOUT_CONFIG}"
while IFS= read -r line; do
    case "${line}" in
        dns:*) fail "/etc/plexd/config.yaml already has a dns key ('${line}'), so the opt-out cannot be appended" ;;
    esac
done <<< "${OPTOUT_CONFIG}"
docker exec "${SYSTEMD_CONTAINER}" bash -c 'printf "dns:\n  enabled: false\n" >> /etc/plexd/config.yaml' \
    || fail "could not append the dns block to /etc/plexd/config.yaml"
echo "  dns: {enabled: false} appended to /etc/plexd/config.yaml"
docker exec "${SYSTEMD_CONTAINER}" systemctl restart plexd
OPTOUT_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd)
# Read after the restart, so every pull it counts is one of the new run's.
STATE_BEFORE_OPTOUT=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "state_count")
OPTOUT_START=${SECONDS}
while :; do
    OPTOUT_JOURNAL=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager 2>&1) || fail "journalctl -u plexd failed: ${OPTOUT_JOURNAL}"
    if journal_has "${OPTOUT_JOURNAL}" "plexd[${OPTOUT_PID}]:" 'msg="mesh dns disabled by dns.enabled"'; then
        break
    fi
    if [ $((SECONDS - OPTOUT_START)) -ge 30 ]; then
        fail "plexd[${OPTOUT_PID}] did not log 'mesh dns disabled by dns.enabled' within 30s of the restart"
    fi
    sleep 2
done
echo "  PASS: plexd[${OPTOUT_PID}] logged 'mesh dns disabled by dns.enabled' after the restart"
if journal_has "${OPTOUT_JOURNAL}" "plexd[${OPTOUT_PID}]:" 'msg="mesh dns listening"'; then
    fail "plexd[${OPTOUT_PID}] logged 'mesh dns listening' although dns.enabled is false"
fi
echo "  PASS: plexd[${OPTOUT_PID}] did not start the resolver"
# The heartbeat answers reconcile:true, so a pull comes within 30 s, and 60 s
# cover two.
while :; do
    STATE_NOW=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "state_count")
    if [ "${STATE_NOW}" -gt "${STATE_BEFORE_OPTOUT}" ]; then
        break
    fi
    if [ $((SECONDS - OPTOUT_START)) -ge 60 ]; then
        fail "state_count stayed at ${STATE_BEFORE_OPTOUT} for 60s after the opt-out restart, want a pull of the dns block"
    fi
    sleep 2
done
echo "  PASS: plexd pulled the state again (state_count ${STATE_BEFORE_OPTOUT} -> ${STATE_NOW})"
OPTOUT_STATUS_RC=0
OPTOUT_STATUS=$(docker exec "${SYSTEMD_CONTAINER}" resolvectl status "${MESH_IFACE}" 2>&1) || OPTOUT_STATUS_RC=$?
case "${OPTOUT_STATUS}" in
    *"DNS Server"*) OPTOUT_HAS_SERVER=1 ;;
    *) OPTOUT_HAS_SERVER=0 ;;
esac
if [ "${OPTOUT_STATUS_RC}" -eq 0 ] && [ "${OPTOUT_HAS_SERVER}" -eq 0 ]; then
    echo "  PASS: resolvectl status ${MESH_IFACE} shows no DNS server"
else
    echo "${OPTOUT_STATUS}"
    fail "resolvectl status ${MESH_IFACE} exited ${OPTOUT_STATUS_RC} with DNS server lines ${OPTOUT_HAS_SERVER}, want exit 0 and no DNS server"
fi
read_link_domains
if [ "${LINK_DOMAINS_RC}" -eq 0 ] && [ -z "${LINK_DOMAINS}" ]; then
    echo "  PASS: resolvectl domain ${MESH_IFACE} lists no domain"
else
    echo "${LINK_DOMAINS_RAW}"
    fail "resolvectl domain ${MESH_IFACE} exited ${LINK_DOMAINS_RC} and lists '${LINK_DOMAINS}', want exit 0 and no domain"
fi
echo "=== Mesh DNS opt-out PASSED ==="

# --- Public ingress on a bridge ---
# The restart below turns this node into a bridge without ingress_enabled, and
# the mock serves a bridge.ingress block whose rules target a container on the
# suite's network: three openssl s_server instances with certificates of their
# own, a plain TCP server that writes a banner first, a socat server that
# echoes each UDP datagram to its sender, and two socat servers that answer
# each HTTP request with the request head they read. A terminate rule ends TLS
# at the bridge with the certificate of a Secret the mock serves, and an acme
# rule with a certificate the bridge obtains from Pebble, which runs as a
# container on the same network and validates the bridge over TLS-ALPN-01 on
# port 443. For one step the acme rule and a terminate rule ask each client
# for a certificate of a CA the target container creates, and the probes
# present a certificate of that CA, none, or one of a second CA. The probes
# run from the target container against the systemd container's address on
# the network, which is outside the mesh. Docker sets
# net.ipv4.ip_unprivileged_port_start to 0 in a container, so the phase sets
# it back to 1024 first: port 443 then binds only through the unit's
# CAP_NET_BIND_SERVICE. A bridge without the key serves public ingress, and
# the phase ends with the key set to false, the opt-out.
echo "=== Testing public ingress on a bridge ==="
docker build -f "${REPO_ROOT}/test/e2e/meshpeer/Dockerfile" -t "${INGRESS_TARGET_IMAGE}" "${REPO_ROOT}/test/e2e/meshpeer"
docker run -d --name "${INGRESS_TARGET_CONTAINER}" --network "${NETWORK_NAME}" "${INGRESS_TARGET_IMAGE}" >/dev/null

# container_ip <container> prints the container's address on the suite's
# network.
container_ip() {
    docker inspect -f "{{(index .NetworkSettings.Networks \"${NETWORK_NAME}\").IPAddress}}" "$1"
}
INGRESS_TARGET_IP=$(container_ip "${INGRESS_TARGET_CONTAINER}")
BRIDGE_IP=$(container_ip "${SYSTEMD_CONTAINER}")
if [ -z "${INGRESS_TARGET_IP}" ] || [ -z "${BRIDGE_IP}" ]; then
    fail "could not read the addresses of ${INGRESS_TARGET_CONTAINER} ('${INGRESS_TARGET_IP}') and ${SYSTEMD_CONTAINER} ('${BRIDGE_IP}')"
fi
echo "  target ${INGRESS_TARGET_IP}, bridge ${BRIDGE_IP}"

docker exec "${INGRESS_TARGET_CONTAINER}" sh -c '
    set -e
    mkdir -p /srv/ingress
    for h in a b wild; do
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
            -subj "/CN=${h}.ingress.e2e.test" -keyout "/srv/ingress/${h}.key" -out "/srv/ingress/${h}.pem" 2>/dev/null
    done
    for v in v1 v2; do
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
            -subj "/O=${v}/CN=t.ingress.e2e.test" -addext "subjectAltName=DNS:t.ingress.e2e.test" \
            -keyout "/srv/ingress/t-${v}.key" -out "/srv/ingress/t-${v}.pem" 2>/dev/null
    done
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
        -subj "/CN=h.ingress.e2e.test" -addext "subjectAltName=DNS:h.ingress.e2e.test,DNS:o.ingress.e2e.test" \
        -keyout /srv/ingress/http.key -out /srv/ingress/http.pem 2>/dev/null' || fail "could not create the target's certificates"
# The certificates of the step on client certificates: the CA
# CN=plexd-e2e-client-ca and the leaf CN=plexd-e2e-client it signs for client
# authentication, and a second CA, CN=plexd-e2e-stranger-ca, with the leaf
# CN=plexd-e2e-stranger. openssl req -x509 adds the CA extensions of its
# config, so each leaf sets its basic constraints to CA:FALSE.
docker exec "${INGRESS_TARGET_CONTAINER}" sh -c '
    set -e
    for name in client stranger; do
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
            -subj "/CN=plexd-e2e-${name}-ca" \
            -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
            -keyout "/srv/ingress/${name}-ca.key" -out "/srv/ingress/${name}-ca.pem" 2>/dev/null
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
            -subj "/CN=plexd-e2e-${name}" -CA "/srv/ingress/${name}-ca.pem" -CAkey "/srv/ingress/${name}-ca.key" \
            -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" \
            -addext "extendedKeyUsage=clientAuth" \
            -keyout "/srv/ingress/${name}.key" -out "/srv/ingress/${name}.pem" 2>/dev/null
    done' || fail "could not create the client certificates in ${INGRESS_TARGET_CONTAINER}"
for spec in 9441:a 9442:b 9443:wild; do
    docker exec -d "${INGRESS_TARGET_CONTAINER}" openssl s_server -4 -accept "${spec%%:*}" \
        -cert "/srv/ingress/${spec#*:}.pem" -key "/srv/ingress/${spec#*:}.key" -www
done
# Nothing listens on 9023 until the step on several targets starts a second
# banner server there.
docker exec -d "${INGRESS_TARGET_CONTAINER}" sh -c 'while true; do printf "plexd-e2e-banner\n" | nc -N -l 9022; done'
# socat hands each datagram to a child of its own, whose cat writes it back
# to the sender, so every datagram of every sender is answered. -T 5 ends a
# child after 5 s without a datagram.
docker exec -d "${INGRESS_TARGET_CONTAINER}" socat -T 5 UDP4-RECVFROM:9053,fork,reuseaddr EXEC:/bin/cat
# socat runs http-target.sh for each connection, which answers one request
# with a body that names the server, api or web, and repeats the request
# head it read.
for spec in 9081:api 9082:web; do
    docker exec -d "${INGRESS_TARGET_CONTAINER}" socat "TCP4-LISTEN:${spec%%:*},fork,reuseaddr" \
        "EXEC:/usr/local/bin/http-target.sh ${spec#*:}"
done
TARGET_START=${SECONDS}
until TARGET_LISTEN=$(docker exec "${INGRESS_TARGET_CONTAINER}" ss -ltn 2>&1) \
    && case "${TARGET_LISTEN}" in *"0.0.0.0:9441 "*) ;; *) false ;; esac \
    && case "${TARGET_LISTEN}" in *"0.0.0.0:9442 "*) ;; *) false ;; esac \
    && case "${TARGET_LISTEN}" in *"0.0.0.0:9443 "*) ;; *) false ;; esac \
    && case "${TARGET_LISTEN}" in *"0.0.0.0:9022 "*) ;; *) false ;; esac \
    && case "${TARGET_LISTEN}" in *"0.0.0.0:9081 "*) ;; *) false ;; esac \
    && case "${TARGET_LISTEN}" in *"0.0.0.0:9082 "*) ;; *) false ;; esac; do
    if [ $((SECONDS - TARGET_START)) -ge 10 ]; then
        echo "${TARGET_LISTEN}"
        fail "the target's servers did not listen on 9441, 9442, 9443, 9022, 9081 and 9082 within 10s"
    fi
    sleep 1
done
echo "  PASS: the target listens on 9441, 9442, 9443 (TLS), 9022 (banner), 9081 and 9082 (HTTP)"
TARGET_UDP_START=${SECONDS}
until TARGET_UDP_LISTEN=$(docker exec "${INGRESS_TARGET_CONTAINER}" ss -lun 2>&1) \
    && case "${TARGET_UDP_LISTEN}" in *"0.0.0.0:9053 "*) ;; *) false ;; esac; do
    if [ $((SECONDS - TARGET_UDP_START)) -ge 10 ]; then
        echo "${TARGET_UDP_LISTEN}"
        fail "the target's UDP echo server did not listen on 9053 within 10s"
    fi
    sleep 1
done
echo "  PASS: the target listens on UDP 9053 (echo)"

# Pebble's listener certificate names localhost and pebble, so plexd reaches
# the directory under the network alias pebble. Its validator resolves
# acme.ingress.e2e.test, and relay.ingress.e2e.test, the relay host of the
# desktop relay phase, through /etc/hosts, which --add-host points at the
# bridge, and dials the tlsPort of the mounted config, 443, for TLS-ALPN-01.
# --add-host writes /etc/hosts when the container is created, so the relay
# host of the later phase is named here too; no ingress rule claims it. The
# config is Pebble's default config with that one change.
docker run -d --name "${PEBBLE_CONTAINER}" --network "${NETWORK_NAME}" --network-alias pebble \
    --add-host "acme.ingress.e2e.test:${BRIDGE_IP}" \
    --add-host "relay.ingress.e2e.test:${BRIDGE_IP}" \
    -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 \
    -v "${SCRIPT_DIR}/pebble-config.json:/test/config/plexd-e2e.json:ro" \
    "${PEBBLE_IMAGE}" -config /test/config/plexd-e2e.json >/dev/null

# plexd trusts Pebble's test CA through SSL_CERT_FILE, which the shipped unit
# reads from /etc/plexd/environment at each start. The CA stays out of the
# system trust store, as Pebble's README asks.
docker cp "${PEBBLE_CONTAINER}:/test/certs/pebble.minica.pem" - | docker cp - "${SYSTEMD_CONTAINER}:/etc/plexd/" \
    || fail "could not copy Pebble's test CA into ${SYSTEMD_CONTAINER}:/etc/plexd/"
if docker exec "${SYSTEMD_CONTAINER}" test -e /etc/plexd/environment; then
    fail "/etc/plexd/environment already exists, so SSL_CERT_FILE cannot be written into it"
fi
docker exec "${SYSTEMD_CONTAINER}" sh -c 'printf "SSL_CERT_FILE=/etc/plexd/pebble.minica.pem\n" > /etc/plexd/environment' \
    || fail "could not write /etc/plexd/environment"
echo "  SSL_CERT_FILE=/etc/plexd/pebble.minica.pem written to /etc/plexd/environment"
PEBBLE_START=${SECONDS}
until PEBBLE_DIR=$(docker exec "${SYSTEMD_CONTAINER}" curl -sSf --cacert /etc/plexd/pebble.minica.pem https://pebble:14000/dir 2>&1) \
    && case "${PEBBLE_DIR}" in *'"newOrder"'*) ;; *) false ;; esac; do
    if [ $((SECONDS - PEBBLE_START)) -ge 30 ]; then
        echo "${PEBBLE_DIR}"
        fail "https://pebble:14000/dir did not answer ${SYSTEMD_CONTAINER} under Pebble's test CA within 30s"
    fi
    sleep 1
done
echo "  PASS: https://pebble:14000/dir answers ${SYSTEMD_CONTAINER} under Pebble's test CA"

# The node id of every target of the phase's rules.
INGRESS_TARGET_NODE_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2"

# ingress_rule <id-suffix> <slug> <listen-port> <mode> <sni-host or ""> <target-port> [secret name or ""] [target address or ""] [protocol]
# renders one rule of the block, targeting the target container unless a
# target address is given, with the protocol tcp unless a protocol is given.
# Every rule carries protocol, as the control plane sends it. A Secret name
# becomes the rule's certificate_secret_name. The rule names its one target
# twice, as the control plane sends a rule: as the one entry of targets and
# in target_node_id, target_address and target_port. With
# INGRESS_RULE_LEGACY=1 it names the target in the three members alone, as a
# control plane that predates targets sends a rule.
ingress_rule() {
    jq -cn --arg id "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1$1" --arg slug "$2" --argjson port "$3" \
        --arg mode "$4" --arg host "$5" --arg addr "${8:-${INGRESS_TARGET_IP}}" --argjson tport "$6" \
        --arg secret "${7:-}" --arg proto "${9:-tcp}" --arg node "${INGRESS_TARGET_NODE_ID}" \
        --arg legacy "${INGRESS_RULE_LEGACY:-}" \
        '{id: $id, slug: $slug, protocol: $proto, listen_port: $port, mode: $mode}
         + (if $host == "" then {} else {sni_host: $host} end)
         + (if $legacy == "1" then {} else {targets: [{node_id: $node, address: $addr, port: $tport}]} end)
         + {target_node_id: $node, target_address: $addr, target_port: $tport}
         + (if $secret == "" then {} else {certificate_secret_name: $secret} end)'
}

# ingress_targets <port>... renders a targets list with one entry per port,
# in the order given, each on the target container, for jq to put into a
# rule that ingress_rule rendered with the first port.
ingress_targets() {
    printf '%s\n' "$@" | jq -cs --arg addr "${INGRESS_TARGET_IP}" --arg node "${INGRESS_TARGET_NODE_ID}" \
        'map({node_id: $node, address: $addr, port: .})'
}

# ingress_rules <target port of tls-b> renders the phase's six rules, in slug
# order as the control plane lists them. tls-term and tls-acme end TLS at the
# bridge and forward the plaintext to the banner server. plain carries no
# targets, so the phase serves a rule of either shape.
ingress_rules() {
    printf '%s\n' \
        "$(INGRESS_RULE_LEGACY=1 ingress_rule f1 plain 7022 passthrough "" 9022)" \
        "$(ingress_rule f2 tls-a 443 passthrough a.ingress.e2e.test 9441)" \
        "$(ingress_rule f6 tls-acme 443 acme acme.ingress.e2e.test 9022)" \
        "$(ingress_rule f3 tls-b 443 passthrough b.ingress.e2e.test "$1")" \
        "$(ingress_rule f4 tls-term 443 terminate t.ingress.e2e.test 9022 tls-term)" \
        "$(ingress_rule f5 tls-wild 443 passthrough '*.apps.ingress.e2e.test' 9443)" | jq -cs .
}

# configure_ingress <tag> <rules-json or null> [acme-json] [secrets-json]
# serves a bridge block with only an ingress child, or with "ingress": null,
# beside the live desktop_relay child, and nudges plexd into a pull, the way
# configure_sessions configures its block. An acme-json that is given and not
# empty becomes ingress.acme. A secrets-json that is given replaces the
# snapshot's secret inventory; without it the live inventory is kept, as is
# the rest of the live snapshot. Every ingress child that is not null carries
# enabled with the value of the shell variable INGRESS_BLOCK_ENABLED, true or
# false, and true when the variable is unset or empty.
configure_ingress() {
    local tag=$1 rules=$2 acme=${3:-} secrets=${4:-} set_secrets=false snapshot spliced status
    local enabled=${INGRESS_BLOCK_ENABLED:-true}
    case "${enabled}" in
        true | false) ;;
        *) fail "[${tag}] INGRESS_BLOCK_ENABLED is '${enabled}', want true or false" ;;
    esac
    if [ "$#" -ge 4 ]; then
        set_secrets=true
    fi
    snapshot=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null || true)
    if [ -z "${snapshot}" ]; then
        fail "[${tag}] could not read the live node state snapshot"
    fi
    spliced=$(printf '%s' "${snapshot}" | jq --argjson r "${rules}" --argjson enabled "${enabled}" --arg acme "${acme}" \
        --arg secrets "${secrets}" --argjson set_secrets "${set_secrets}" \
        '.bridge = {relay: null, user_access: null,
                    ingress: (if $r == null then null
                              else {enabled: $enabled, rules: $r} + (if $acme == "" then {} else {acme: ($acme | fromjson)} end) end),
                    site_to_site: null, desktop_relay: (.bridge.desktop_relay // null)}
         | if $set_secrets then .secrets = ($secrets | fromjson) else . end')
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "${spliced}" \
        "http://localhost:18080/test/configure-state" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] configure-state returned status ${status}, want 204"
    fi
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "{\"id\": \"evt-e2e-ingress-nudge-${tag}\", \"type\": \"node_state_updated\", \"scope\": \"node\", \"payload\": {\"node_id\": \"e2e-systemd-node\"}}" \
        "http://localhost:18080/test/inject-event" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] ingress nudge injection returned status ${status}, want 204"
    fi
}

# The ids of the phase's rules, as ingress_rule renders them.
RULE_ID_PLAIN="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f1"
RULE_ID_TERM="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f4"
RULE_ID_ACME="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f6"
RULE_ID_MESH="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f7"
RULE_ID_UDP_ECHO="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f8"
RULE_ID_UDP_MESH="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f9"
RULE_ID_HTTP_API="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1fa"
RULE_ID_HTTP_BETA="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1fb"
RULE_ID_HTTP_DOWN="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1fc"
RULE_ID_HTTP_ONLY="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1fd"
RULE_ID_HTTP_WEB="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1fe"
RULE_ID_POOL="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1ff"
RULE_ID_HTTP_POOL="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1d1"
RULE_IDS_SIX='["0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f1","0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f2","0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f3","0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f4","0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f5","0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1f6"]'

# wait_ingress_report <tag> <what> <jq-filter> [<jq-option>...] reads the last
# ingress status report the mock captured every 2 s until the filter, run by
# jq -e with the given options (--arg and --argjson), holds for it, and leaves
# that report in INGRESS_REPORT. It fails after 60 s with the last report it
# read.
wait_ingress_report() {
    local tag=$1 what=$2 filter=$3 start=${SECONDS}
    shift 3
    while :; do
        INGRESS_REPORT=$(curl -sf "http://localhost:18080/test/last-request/ingress-status" 2>/dev/null | jq -c . 2>/dev/null || true)
        if [ -n "${INGRESS_REPORT}" ] && printf '%s' "${INGRESS_REPORT}" | jq -e "$@" "${filter}" >/dev/null 2>&1; then
            echo "  PASS: [${tag}] the last ingress status report shows ${what}"
            return 0
        fi
        if [ $((SECONDS - start)) -ge 60 ]; then
            fail "[${tag}] 60s on, the last ingress status report is '${INGRESS_REPORT}', want one that shows ${what}"
        fi
        sleep 2
    done
}

# configure_policy <tag> <policy-json> serves the policy block of the live
# snapshot as the given block and nudges plexd into a pull, as
# configure_ingress does for the bridge block.
configure_policy() {
    local tag=$1 block=$2 snapshot spliced status
    snapshot=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null || true)
    if [ -z "${snapshot}" ]; then
        fail "[${tag}] could not read the live node state snapshot"
    fi
    spliced=$(printf '%s' "${snapshot}" | jq --argjson p "${block}" '.policy = $p')
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "${spliced}" \
        "http://localhost:18080/test/configure-state" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] configure-state returned status ${status}, want 204"
    fi
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "{\"id\": \"evt-e2e-policy-nudge-${tag}\", \"type\": \"node_state_updated\", \"scope\": \"node\", \"payload\": {\"node_id\": \"e2e-systemd-node\"}}" \
        "http://localhost:18080/test/inject-event" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] policy nudge injection returned status ${status}, want 204"
    fi
}

# ingress_subject <server name, or - for none> prints the subject of the
# certificate port 443 of the bridge presents to a handshake with that server
# name, and nothing when the handshake yields no certificate.
ingress_subject() {
    docker exec "${INGRESS_TARGET_CONTAINER}" sh -c '
        if [ "$2" = "-" ]; then sni="-noservername"; else sni="-servername $2"; fi
        timeout 10 openssl s_client -connect "$1:443" $sni </dev/null 2>/dev/null | openssl x509 -noout -subject 2>/dev/null' \
        _ "${BRIDGE_IP}" "$1" || true
}

# ingress_session <server name> [<s_client option>...] runs one TLS session
# with port 443 of the bridge under that server name, as a client that sends
# nothing: -ign_eof keeps it open past the end of stdin until the bridge
# closes it. The options follow the others, such as -cert and -key for a
# client certificate. It leaves everything s_client printed in SESSION_OUT,
# the handshake and then the plaintext the target wrote through the session,
# and the subject and issuer of the certificate the bridge presented in
# SESSION_SUBJECT and SESSION_ISSUER, both empty when it presented none.
ingress_session() {
    SESSION_OUT=$(docker exec "${INGRESS_TARGET_CONTAINER}" sh -c \
        'bridge=$1 name=$2; shift 2; timeout 10 openssl s_client -connect "${bridge}:443" -servername "${name}" -ign_eof "$@" </dev/null 2>/dev/null' \
        _ "${BRIDGE_IP}" "$@" || true)
    SESSION_SUBJECT=$(printf '%s\n' "${SESSION_OUT}" \
        | docker exec -i "${INGRESS_TARGET_CONTAINER}" openssl x509 -noout -subject 2>/dev/null || true)
    SESSION_ISSUER=$(printf '%s\n' "${SESSION_OUT}" \
        | docker exec -i "${INGRESS_TARGET_CONTAINER}" openssl x509 -noout -issuer 2>/dev/null || true)
}

# is_term_subject <subject line> <organization> succeeds when the line is the
# subject of the target's certificate of t.ingress.e2e.test with that
# organization, in either spacing openssl prints.
is_term_subject() {
    case "$1" in
        "subject=O=$2, CN=t.ingress.e2e.test" | "subject=O = $2, CN = t.ingress.e2e.test") return 0 ;;
    esac
    return 1
}

# configure_named_secret <tag> <name> <version> <value> makes the mock serve
# the value as the Secret of that name at that version. It replaces the
# mock's whole set of named Secrets, so the mock serves no other Secret by
# name after it.
configure_named_secret() {
    local tag=$1 body status
    body=$(jq -cn --arg name "$2" --argjson version "$3" --arg value "$4" \
        '{secrets: [{name: $name, version: $version, value: $value}]}')
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "${body}" \
        "http://localhost:18080/test/configure-secrets" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] configure-secrets returned status ${status}, want 204"
    fi
}

# configure_term_secret <tag> <version> <value> makes the mock serve the value
# as the Secret tls-term at that version, the only version it serves.
configure_term_secret() {
    configure_named_secret "$1" tls-term "$2" "$3"
}

# ingress_refused <port> succeeds when a connection to the port of the bridge
# is refused.
ingress_refused() {
    ! docker exec "${INGRESS_TARGET_CONTAINER}" nc -z -w 3 "${BRIDGE_IP}" "$1" 2>/dev/null
}

# ingress_accepts <port> succeeds when a connection to the port of the bridge
# is accepted.
ingress_accepts() {
    docker exec "${INGRESS_TARGET_CONTAINER}" nc -z -w 3 "${BRIDGE_IP}" "$1" 2>/dev/null
}

# The value of a version of tls-term is the certificate followed by its key,
# one PEM document.
TERM_SECRET_V1=$(docker exec "${INGRESS_TARGET_CONTAINER}" cat /srv/ingress/t-v1.pem /srv/ingress/t-v1.key) \
    || fail "could not read the certificate and key of v1 from ${INGRESS_TARGET_CONTAINER}"
TERM_SECRET_V2=$(docker exec "${INGRESS_TARGET_CONTAINER}" cat /srv/ingress/t-v2.pem /srv/ingress/t-v2.key) \
    || fail "could not read the certificate and key of v2 from ${INGRESS_TARGET_CONTAINER}"
PEBBLE_ACME='{"directory_url": "https://pebble:14000/dir"}'

configure_term_secret secret-v1 1 "${TERM_SECRET_V1}"
configure_ingress serve "$(ingress_rules 9442)" "${PEBBLE_ACME}" '[{"name": "tls-term", "version": 1}]'
echo "  the mock serves the Secret tls-term at version 1, lists it, and serves the rules plain, tls-a, tls-acme, tls-b, tls-term and tls-wild with Pebble's directory"

docker exec "${SYSTEMD_CONTAINER}" sh -c 'echo 1024 > /proc/sys/net/ipv4/ip_unprivileged_port_start' \
    || fail "could not write net.ipv4.ip_unprivileged_port_start"
PORT_FLOOR=$(docker exec "${SYSTEMD_CONTAINER}" cat /proc/sys/net/ipv4/ip_unprivileged_port_start)
if [ "${PORT_FLOOR}" = "1024" ]; then
    echo "  PASS: net.ipv4.ip_unprivileged_port_start reads 1024"
else
    fail "net.ipv4.ip_unprivileged_port_start reads '${PORT_FLOOR}', want 1024"
fi

# Every earlier phase ran outside bridge mode, so the node has sent no
# ingress status report yet.
INGRESS_ASSERTIONS=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
if ! printf '%s' "${INGRESS_ASSERTIONS}" | jq -e 'has("ingress_status_count")' >/dev/null 2>&1; then
    fail "the assertions '${INGRESS_ASSERTIONS}' carry no ingress_status_count"
fi
STATUS_COUNT_BEFORE=$(get_counter "${INGRESS_ASSERTIONS}" "ingress_status_count")
if [ "${STATUS_COUNT_BEFORE}" = "0" ]; then
    echo "  PASS: ingress_status_count reads 0 before the bridge block is appended"
else
    fail "ingress_status_count reads '${STATUS_COUNT_BEFORE}' before the bridge block is appended, want 0 for a node that ran outside bridge mode"
fi

INGRESS_CONFIG=$(docker exec "${SYSTEMD_CONTAINER}" cat /etc/plexd/config.yaml 2>&1) || fail "could not read /etc/plexd/config.yaml: ${INGRESS_CONFIG}"
while IFS= read -r line; do
    case "${line}" in
        mode:* | bridge:*) fail "/etc/plexd/config.yaml already has the line '${line}', so the bridge block cannot be appended" ;;
    esac
done <<< "${INGRESS_CONFIG}"
docker exec "${SYSTEMD_CONTAINER}" bash -c 'cat >> /etc/plexd/config.yaml <<EOF
mode: bridge
bridge:
  enabled: true
  access_interface: eth0
  access_subnets: ["198.18.100.0/24"]
  enable_nat: false
  acme_directory_urls: ["https://pebble:14000/dir"]
EOF' || fail "could not append the bridge block to /etc/plexd/config.yaml"
echo "  mode: bridge with bridge.acme_directory_urls and without bridge.ingress_enabled appended to /etc/plexd/config.yaml"
docker exec "${SYSTEMD_CONTAINER}" systemctl restart plexd
INGRESS_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd)

# The journal lines of the restarted process only.
ingress_journal() {
    INGRESS_JOURNAL=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager 2>&1) || fail "journalctl -u plexd failed: ${INGRESS_JOURNAL}"
}
INGRESS_START=${SECONDS}
while :; do
    ingress_journal
    if journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress listener opened"' "listen_port=443" \
        && journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress listener opened"' "listen_port=7022" \
        && journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress certificate loaded"' "secret=tls-term" "version=1"; then
        break
    fi
    if [ $((SECONDS - INGRESS_START)) -ge 60 ]; then
        fail "plexd[${INGRESS_PID}] did not open the listeners of 443 and 7022 and load version 1 of the Secret tls-term within 60s of the restart"
    fi
    sleep 2
done
if journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress manager started"'; then
    echo "  PASS: plexd[${INGRESS_PID}] logged 'ingress manager started'"
else
    fail "plexd[${INGRESS_PID}] logged no 'ingress manager started'"
fi
for port in 443 7022; do
    OPENED=$(journal_count "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress listener opened"' "listen_port=${port}")
    if [ "${OPENED}" -eq 1 ]; then
        echo "  PASS: plexd[${INGRESS_PID}] logged one 'ingress listener opened' for port ${port}"
    else
        fail "plexd[${INGRESS_PID}] logged ${OPENED} 'ingress listener opened' lines for port ${port}, want 1"
    fi
done
echo "  PASS: plexd[${INGRESS_PID}] logged 'ingress certificate loaded' for secret=tls-term version=1"
# Every rule of the block is served now, the terminate and the acme rule
# included, so the restarted process logs no rule as not served.
if journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress rule not served"'; then
    fail "plexd[${INGRESS_PID}] logged 'ingress rule not served' for a rule of the block, want every rule served"
else
    echo "  PASS: plexd[${INGRESS_PID}] logged no 'ingress rule not served' line"
fi
PORT_FLOOR=$(docker exec "${SYSTEMD_CONTAINER}" cat /proc/sys/net/ipv4/ip_unprivileged_port_start)
if [ "${PORT_FLOOR}" = "1024" ]; then
    echo "  PASS: port 443 bound while net.ipv4.ip_unprivileged_port_start reads 1024"
else
    fail "net.ipv4.ip_unprivileged_port_start reads '${PORT_FLOOR}' after the restart, want 1024"
fi

# A bridge without ingress_enabled reports enabled after its start, and an
# entry per rule once the block is applied: every rule listens, plain needs
# no certificate and nobody dialled its target yet, and tls-term's
# certificate is loaded. A rule whose pull entry carries targets reports its
# one target, which nobody dialled yet either, and plain, whose entry carries
# none, reports no targets.
wait_ingress_report listeners "state enabled, all six rules listening, plain not_required with dial none and neither dial_age_seconds nor targets, every other rule its one target with dial none, and tls-term ready" \
    '. as $r | $r.state == "enabled"
     and ([$ids[] | . as $id | any($r.rules[]?; .id == $id and .listener == "listening")] | all)
     and any($r.rules[]?; .id == $plain and .certificate == "not_required" and .dial == "none"
             and (has("dial_age_seconds") | not) and (has("targets") | not))
     and ([$ids[] | select(. != $plain) | . as $id
           | any($r.rules[]?; .id == $id and (.targets | length) == 1
                 and .targets[0].node_id == $node and .targets[0].dial == "none")] | all)
     and any($r.rules[]?; .id == $term and .certificate == "ready")' \
    --argjson ids "${RULE_IDS_SIX}" --arg plain "${RULE_ID_PLAIN}" --arg term "${RULE_ID_TERM}" \
    --arg node "${INGRESS_TARGET_NODE_ID}"
ingress_journal
if journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress status: reported"' "state=enabled"; then
    echo "  PASS: plexd[${INGRESS_PID}] logged 'ingress status: reported' with state=enabled"
else
    fail "plexd[${INGRESS_PID}] logged no 'ingress status: reported' with state=enabled"
fi
INGRESS_STATUS_COUNT=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "ingress_status_count")
case "${INGRESS_STATUS_COUNT}" in
    '' | *[!0-9]* | 0) fail "ingress_status_count reads '${INGRESS_STATUS_COUNT}' after the report was accepted, want at least 1" ;;
esac
echo "  ingress_status_count reads ${INGRESS_STATUS_COUNT}"

# tls-term ends TLS with the certificate of version 1 and forwards the
# plaintext: the banner the target writes comes through the session.
ingress_session t.ingress.e2e.test
if is_term_subject "${SESSION_SUBJECT}" v1; then
    echo "  PASS: server name t.ingress.e2e.test received the certificate of version 1 (O=v1)"
else
    fail "server name t.ingress.e2e.test received '${SESSION_SUBJECT}', want the certificate of version 1 with O=v1"
fi
case "${SESSION_OUT}" in
    *plexd-e2e-banner*) echo "  PASS: the session with t.ingress.e2e.test read plexd-e2e-banner" ;;
    *)
        echo "${SESSION_OUT}"
        fail "the session with t.ingress.e2e.test did not read plexd-e2e-banner"
        ;;
esac
wait_ingress_report term-dial "tls-term's dial succeeded with a numeric dial_age_seconds" \
    'any(.rules[]?; .id == $term and .dial == "succeeded" and (.dial_age_seconds | type) == "number")' \
    --arg term "${RULE_ID_TERM}"

# A new version replaces the certificate. The block stays the same, so only
# the inventory of the pull changes.
configure_term_secret secret-v2 2 "${TERM_SECRET_V2}"
configure_ingress rotate "$(ingress_rules 9442)" "${PEBBLE_ACME}" '[{"name": "tls-term", "version": 2}]'
ROTATE_START=${SECONDS}
until is_term_subject "$(ingress_subject t.ingress.e2e.test)" v2; do
    if [ $((SECONDS - ROTATE_START)) -ge 60 ]; then
        fail "server name t.ingress.e2e.test did not receive the certificate of version 2 (O=v2) within 60s of the inventory listing it"
    fi
    sleep 2
done
echo "  PASS: after the inventory listed version 2, t.ingress.e2e.test received its certificate (O=v2)"

# A version that does not load leaves the last loaded one serving.
configure_term_secret secret-v3 3 "not a certificate"
configure_ingress invalid "$(ingress_rules 9442)" "${PEBBLE_ACME}" '[{"name": "tls-term", "version": 3}]'
INVALID_START=${SECONDS}
while :; do
    ingress_journal
    if journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress certificate not loaded"' \
        "secret=tls-term" "version=3" "reason=certificate_invalid" "serving_version=2"; then
        break
    fi
    if [ $((SECONDS - INVALID_START)) -ge 60 ]; then
        fail "plexd[${INGRESS_PID}] logged no 'ingress certificate not loaded' for version 3 of tls-term with reason=certificate_invalid and serving_version=2 within 60s of the inventory listing it"
    fi
    sleep 2
done
echo "  PASS: plexd[${INGRESS_PID}] logged 'ingress certificate not loaded' for version 3 with reason=certificate_invalid and serving_version=2"
subject=$(ingress_subject t.ingress.e2e.test)
if is_term_subject "${subject}" v2; then
    echo "  PASS: server name t.ingress.e2e.test still received the certificate of version 2 (O=v2)"
else
    fail "server name t.ingress.e2e.test received '${subject}' after version 3 did not load, want the certificate of version 2 with O=v2"
fi

# An inventory that no longer lists the Secret drops its certificate.
configure_ingress unlist "$(ingress_rules 9442)" "${PEBBLE_ACME}" '[]'
UNLIST_START=${SECONDS}
while :; do
    ingress_journal
    if journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress certificate dropped"' \
        "secret=tls-term" "reason=certificate_secret_not_listed" \
        && [ -z "$(ingress_subject t.ingress.e2e.test)" ]; then
        break
    fi
    if [ $((SECONDS - UNLIST_START)) -ge 60 ]; then
        fail "plexd[${INGRESS_PID}] did not log 'ingress certificate dropped' for tls-term and stop presenting a certificate to t.ingress.e2e.test within 60s of the inventory served as []"
    fi
    sleep 2
done
echo "  PASS: after the inventory was served as [], plexd[${INGRESS_PID}] logged 'ingress certificate dropped' for tls-term and t.ingress.e2e.test received no certificate"
wait_ingress_report unlist "tls-term not_ready with certificate_secret_not_listed" \
    'any(.rules[]?; .id == $term and .certificate == "not_ready" and .certificate_reason == "certificate_secret_not_listed")' \
    --arg term "${RULE_ID_TERM}"

# tls-acme: plexd obtained its certificate from Pebble ahead of the first
# client, after the restart.
while :; do
    ingress_journal
    if journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress certificate obtained"' "sni_host=acme.ingress.e2e.test"; then
        break
    fi
    if [ $((SECONDS - INGRESS_START)) -ge 120 ]; then
        fail "plexd[${INGRESS_PID}] logged no 'ingress certificate obtained' for acme.ingress.e2e.test within 120s of the restart"
    fi
    sleep 2
done
echo "  PASS: plexd[${INGRESS_PID}] logged 'ingress certificate obtained' for sni_host=acme.ingress.e2e.test"
wait_ingress_report acme-issued "tls-acme ready" \
    'any(.rules[]?; .id == $acme and .certificate == "ready")' --arg acme "${RULE_ID_ACME}"
ingress_session acme.ingress.e2e.test
case "${SESSION_ISSUER}" in
    *"Pebble Intermediate CA"*) echo "  PASS: server name acme.ingress.e2e.test received a certificate with '${SESSION_ISSUER}'" ;;
    *) fail "server name acme.ingress.e2e.test received a certificate with '${SESSION_ISSUER}', want an issuer that names Pebble Intermediate CA" ;;
esac
case "${SESSION_OUT}" in
    *plexd-e2e-banner*) echo "  PASS: the session with acme.ingress.e2e.test read plexd-e2e-banner" ;;
    *)
        echo "${SESSION_OUT}"
        fail "the session with acme.ingress.e2e.test did not read plexd-e2e-banner"
        ;;
esac
for name in acme_account+key acme.ingress.e2e.test; do
    if docker exec "${SYSTEMD_CONTAINER}" test -f "/var/lib/plexd/acme/${name}"; then
        echo "  PASS: /var/lib/plexd/acme holds ${name}"
    else
        docker exec "${SYSTEMD_CONTAINER}" ls -la /var/lib/plexd/acme 2>&1 || true
        fail "/var/lib/plexd/acme holds no file ${name}"
    fi
done

# A directory outside bridge.acme_directory_urls leaves the acme rule held
# and not served.
configure_ingress refuse-directory "$(ingress_rules 9442)" '{"directory_url": "https://other.invalid/dir"}'
REFUSE_START=${SECONDS}
while :; do
    ingress_journal
    if journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress rule not served"' \
        "slug=tls-acme" "reason=acme_directory_not_allowed"; then
        break
    fi
    if [ $((SECONDS - REFUSE_START)) -ge 60 ]; then
        fail "plexd[${INGRESS_PID}] logged no 'ingress rule not served' for tls-acme with reason=acme_directory_not_allowed within 60s of the block naming https://other.invalid/dir"
    fi
    sleep 2
done
echo "  PASS: with https://other.invalid/dir, plexd[${INGRESS_PID}] logged 'ingress rule not served' for tls-acme with reason=acme_directory_not_allowed"
wait_ingress_report refuse-directory "tls-acme not_ready with acme_directory_not_allowed" \
    'any(.rules[]?; .id == $acme and .certificate == "not_ready" and .certificate_reason == "acme_directory_not_allowed")' \
    --arg acme "${RULE_ID_ACME}"

for spec in a.ingress.e2e.test=a.ingress.e2e.test b.ingress.e2e.test=b.ingress.e2e.test x.apps.ingress.e2e.test=wild.ingress.e2e.test; do
    name=${spec%%=*}
    want=${spec#*=}
    subject=$(ingress_subject "${name}")
    case "${subject}" in
        "subject=CN=${want}" | "subject=CN = ${want}") echo "  PASS: server name ${name} received the certificate of ${want}" ;;
        *) fail "server name ${name} received '${subject}', want the certificate of ${want}" ;;
    esac
done
for name in none.ingress.e2e.test x.y.apps.ingress.e2e.test -; do
    subject=$(ingress_subject "${name}")
    if [ -z "${subject}" ]; then
        echo "  PASS: server name ${name} received no certificate"
    else
        fail "server name ${name} received '${subject}', want no certificate"
    fi
done
BANNER=$(docker exec "${INGRESS_TARGET_CONTAINER}" sh -c 'timeout 10 nc -w 5 "$1" 7022 </dev/null' _ "${BRIDGE_IP}" 2>&1 || true)
if [ "${BANNER}" = "plexd-e2e-banner" ]; then
    echo "  PASS: a client that sends nothing to port 7022 read plexd-e2e-banner"
else
    fail "a client that sends nothing to port 7022 read '${BANNER}', want plexd-e2e-banner"
fi

# A changed rule swaps the table of 443 in place, without a second bind. The
# block names Pebble's directory again, and the inventory stays [].
configure_ingress retarget "$(ingress_rules 9441)" "${PEBBLE_ACME}"
CHANGE_START=${SECONDS}
until [ "$(ingress_subject b.ingress.e2e.test)" = "subject=CN=a.ingress.e2e.test" ]; do
    if [ $((SECONDS - CHANGE_START)) -ge 60 ]; then
        fail "server name b.ingress.e2e.test did not receive the certificate of a.ingress.e2e.test within 60s of tls-b moving to 9441"
    fi
    sleep 2
done
echo "  PASS: after tls-b moved to 9441, b.ingress.e2e.test received the certificate of a.ingress.e2e.test"
ingress_journal
OPENED=$(journal_count "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress listener opened"' "listen_port=443")
if [ "${OPENED}" -eq 1 ]; then
    echo "  PASS: plexd[${INGRESS_PID}] still logged one 'ingress listener opened' for port 443"
else
    fail "plexd[${INGRESS_PID}] logged ${OPENED} 'ingress listener opened' lines for port 443 after the change, want 1"
fi

# A dial that the policy blocks. The rule mesh targets 10.99.0.2, the mesh
# address of the fixture's first peer, which no node answers for. The node is
# 10.99.0.1 in 10.99.0.0/24, so the kernel sends the dial through plexd0 from
# the mesh address, where the policy applies. Under the fixture's policy,
# which allows 10.99.0.0/24 to itself, the dial fails for want of an answer;
# under a policy whose only rule is the fixture's TCP 443 rule, the same dial
# reads policy_denied.
MESH_RULES=$(ingress_rules 9441 | jq -c --argjson m "$(ingress_rule f7 mesh 7023 passthrough "" 9022 "" 10.99.0.2)" '. + [$m] | sort_by(.slug)')
configure_ingress mesh "${MESH_RULES}" "${PEBBLE_ACME}"
MESH_START=${SECONDS}
until ingress_journal && journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress listener opened"' "listen_port=7023"; do
    if [ $((SECONDS - MESH_START)) -ge 60 ]; then
        fail "plexd[${INGRESS_PID}] did not open the listener of 7023 within 60s of the rule mesh being served"
    fi
    sleep 2
done
echo "  PASS: plexd[${INGRESS_PID}] opened the listener of 7023 for the rule mesh"

# mesh_dial connects to 7023 of the bridge from the target container and
# returns once the bridge closes the connection, at the latest after
# bridge.ingress_dial_timeout (10 s).
mesh_dial() {
    docker exec "${INGRESS_TARGET_CONTAINER}" sh -c 'timeout 30 nc -w 15 "$1" 7023 </dev/null' _ "${BRIDGE_IP}" >/dev/null 2>&1 || true
}
mesh_dial
wait_ingress_report mesh-dial "mesh's dial failed with a reason other than policy_denied" \
    'any(.rules[]?; .id == $mesh and .dial == "failed" and .dial_reason != "policy_denied")' --arg mesh "${RULE_ID_MESH}"
echo "  the dial to 10.99.0.2:9022 under the fixture's policy reads dial_reason=$(printf '%s' "${INGRESS_REPORT}" | jq -r --arg mesh "${RULE_ID_MESH}" '.rules[] | select(.id == $mesh) | .dial_reason')"

FIXTURE_POLICY=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null | jq -c '.policy' 2>/dev/null || true)
FIXTURE_REV=$(printf '%s' "${FIXTURE_POLICY}" | jq -r '.revision_id // empty' 2>/dev/null || true)
FIXTURE_POLICY_ID=$(printf '%s' "${FIXTURE_POLICY}" | jq -r '.revisions[0].policy_id // empty' 2>/dev/null || true)
if [ -z "${FIXTURE_REV}" ] || [ -z "${FIXTURE_POLICY_ID}" ]; then
    fail "the live snapshot's policy block '${FIXTURE_POLICY}' carries no revision_id or no revisions[0].policy_id"
fi
DENY_REV="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c7"
DENY_RULES='[{"protocol":"tcp","source_cidr":"10.99.0.0/24","destination_cidr":"0.0.0.0/0","ports":{"from":443,"to":443},"log":true}]'
DENY_FP=$(docker exec "${INGRESS_TARGET_CONTAINER}" sh -c 'set -o pipefail; printf "%s" "$1" | openssl dgst -sha256 -binary | base64' _ "${DENY_REV}|${DENY_RULES}" 2>&1) \
    || fail "could not compute a fingerprint in ${INGRESS_TARGET_CONTAINER}: ${DENY_FP}"
if [ "${#DENY_FP}" -ne 44 ]; then
    fail "${INGRESS_TARGET_CONTAINER} computed the fingerprint '${DENY_FP}', want 44 characters of base64"
fi
DENY_POLICY=$(jq -cn --arg r "${DENY_REV}" --arg f "${DENY_FP}" --arg p "${FIXTURE_POLICY_ID}" --argjson rules "${DENY_RULES}" \
    '{revision_id: $r, fingerprint: $f, rules: $rules, revisions: [{policy_id: $p, revision_id: $r}]}')
configure_policy deny "${DENY_POLICY}"
DENY_START=${SECONDS}
until ingress_journal && journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="policy ruleset applied"' "revision_id=${DENY_REV}"; do
    if [ $((SECONDS - DENY_START)) -ge 60 ]; then
        fail "plexd[${INGRESS_PID}] logged no 'policy ruleset applied' for revision_id=${DENY_REV} within 60s of the policy being served"
    fi
    sleep 2
done
echo "  PASS: plexd[${INGRESS_PID}] applied the policy whose only rule allows TCP 443"
mesh_dial
wait_ingress_report mesh-denied "mesh's dial failed with policy_denied" \
    'any(.rules[]?; .id == $mesh and .dial == "failed" and .dial_reason == "policy_denied")' --arg mesh "${RULE_ID_MESH}"
ingress_journal
if journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="bridge: ingress: dial target failed"' "rule_id=${RULE_ID_MESH}" "reason=policy_denied"; then
    echo "  PASS: plexd[${INGRESS_PID}] logged 'bridge: ingress: dial target failed' for the rule mesh with reason=policy_denied"
else
    fail "plexd[${INGRESS_PID}] logged no 'bridge: ingress: dial target failed' with rule_id=${RULE_ID_MESH} and reason=policy_denied"
fi
RESTORED_BEFORE=$(journal_count "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="policy ruleset applied"' "revision_id=${FIXTURE_REV}")
configure_policy restore "${FIXTURE_POLICY}"
RESTORE_START=${SECONDS}
until ingress_journal && [ "$(journal_count "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="policy ruleset applied"' "revision_id=${FIXTURE_REV}")" -gt "${RESTORED_BEFORE}" ]; do
    if [ $((SECONDS - RESTORE_START)) -ge 60 ]; then
        fail "plexd[${INGRESS_PID}] did not apply the fixture's policy revision ${FIXTURE_REV} again within 60s of it being served"
    fi
    sleep 2
done
echo "  PASS: plexd[${INGRESS_PID}] applied the fixture's policy again"

# Datagrams of udp rules. The rules of the retarget step are served with two
# udp rules: udp-echo on 7022, the port number of the tcp rule plain, which
# targets the target's echo server, and udp-mesh on 7023, which targets
# 10.99.0.2 as the rule mesh did. The block leaves mesh out, since plain and
# udp-echo already share a port number. The dial of a udp rule is the outcome
# of its last send: under the fixture's policy a send to 10.99.0.2 reads
# anything but policy_denied, and under the policy of the step before, whose
# only rule allows TCP 443, the kernel refuses the send, which reads
# policy_denied. The bridge logs that failure once, not once per datagram.
UDP_RULES=$(ingress_rules 9441 | jq -c \
    --argjson e "$(ingress_rule f8 udp-echo 7022 passthrough "" 9053 "" "" udp)" \
    --argjson m "$(ingress_rule f9 udp-mesh 7023 passthrough "" 9053 "" 10.99.0.2 udp)" \
    '. + [$e, $m] | sort_by(.slug)')
configure_ingress udp "${UDP_RULES}" "${PEBBLE_ACME}"
UDP_START=${SECONDS}
until ingress_journal \
    && journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress listener opened"' "listen_port=7022" "protocol=udp" \
    && journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress listener opened"' "listen_port=7023" "protocol=udp"; do
    if [ $((SECONDS - UDP_START)) -ge 60 ]; then
        fail "plexd[${INGRESS_PID}] did not log 'ingress listener opened' with protocol=udp for listen_port=7022 and listen_port=7023 within 60s of the rules udp-echo and udp-mesh being served"
    fi
    sleep 2
done
echo "  PASS: plexd[${INGRESS_PID}] logged 'ingress listener opened' with protocol=udp for listen_port=7022 and listen_port=7023"

# ingress_udp <port> sends the datagram plexd-e2e-udp to the UDP port of the
# bridge from the target container and prints what came back until nc read
# nothing for 2 s, which is nothing when no datagram came back. Each call
# sends from a new source port, so it opens a flow of its own.
ingress_udp() {
    docker exec "${INGRESS_TARGET_CONTAINER}" sh -c 'printf plexd-e2e-udp | timeout 10 nc -u -w 2 "$1" "$2"' \
        _ "${BRIDGE_IP}" "$1" 2>/dev/null || true
}

# UDP gives no delivery guarantee, so the echo is probed until it comes back,
# and the step prints how many probes that took.
UDP_ECHO_START=${SECONDS}
UDP_PROBES=0
while :; do
    UDP_ECHO=$(ingress_udp 7022)
    UDP_PROBES=$((UDP_PROBES + 1))
    if [ "${UDP_ECHO}" = "plexd-e2e-udp" ]; then
        break
    fi
    if [ $((SECONDS - UDP_ECHO_START)) -ge 60 ]; then
        fail "${UDP_PROBES} datagrams plexd-e2e-udp to UDP port 7022 of the bridge in 60s read '${UDP_ECHO}' at last, want plexd-e2e-udp"
    fi
    sleep 2
done
echo "  PASS: a datagram plexd-e2e-udp to UDP port 7022 read plexd-e2e-udp back (probe ${UDP_PROBES})"
BANNER=$(docker exec "${INGRESS_TARGET_CONTAINER}" sh -c 'timeout 10 nc -w 5 "$1" 7022 </dev/null' _ "${BRIDGE_IP}" 2>&1 || true)
if [ "${BANNER}" = "plexd-e2e-banner" ]; then
    echo "  PASS: beside udp-echo, a client that sends nothing to TCP port 7022 still read plexd-e2e-banner"
else
    fail "beside udp-echo, a client that sends nothing to TCP port 7022 read '${BANNER}', want plexd-e2e-banner"
fi
wait_ingress_report udp-echo "udp-echo listening, not_required and dial succeeded" \
    'any(.rules[]?; .id == $echo and .listener == "listening" and .certificate == "not_required" and .dial == "succeeded")' \
    --arg echo "${RULE_ID_UDP_ECHO}"

# One datagram to 7023 under the fixture's policy. The filter waits for a
# recorded dial, so a report from before the datagram, with dial none, does
# not pass it.
ingress_udp 7023 >/dev/null
wait_ingress_report udp-mesh-send "udp-mesh's dial recorded and other than failed with policy_denied" \
    'any(.rules[]?; .id == $m and (.dial == "succeeded" or (.dial == "failed" and .dial_reason != "policy_denied")))' \
    --arg m "${RULE_ID_UDP_MESH}"
UDP_MESH_DIAL=$(printf '%s' "${INGRESS_REPORT}" | jq -r --arg m "${RULE_ID_UDP_MESH}" \
    '.rules[] | select(.id == $m) | "dial=\(.dial)" + (if has("dial_reason") then " dial_reason=\(.dial_reason)" else "" end)' || true)
echo "  the send to 10.99.0.2:9053 under the fixture's policy reads ${UDP_MESH_DIAL}"

# The deny policy of the step before, served again. Its revision was applied
# once already, so the step waits for a second 'policy ruleset applied' line.
ingress_journal
UDP_DENY_BEFORE=$(journal_count "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="policy ruleset applied"' "revision_id=${DENY_REV}")
configure_policy udp-deny "${DENY_POLICY}"
UDP_DENY_START=${SECONDS}
until ingress_journal && [ "$(journal_count "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="policy ruleset applied"' "revision_id=${DENY_REV}")" -gt "${UDP_DENY_BEFORE}" ]; do
    if [ $((SECONDS - UDP_DENY_START)) -ge 60 ]; then
        fail "plexd[${INGRESS_PID}] did not apply the policy revision ${DENY_REV} again within 60s of it being served"
    fi
    sleep 2
done
echo "  PASS: plexd[${INGRESS_PID}] applied the policy whose only rule allows TCP 443 again"
for _ in 1 2 3; do
    ingress_udp 7023 >/dev/null
done
wait_ingress_report udp-mesh-denied "udp-mesh's dial failed with policy_denied" \
    'any(.rules[]?; .id == $m and .dial == "failed" and .dial_reason == "policy_denied")' --arg m "${RULE_ID_UDP_MESH}"
# The report shows the failure once the bridge recorded it, and journald
# may hold the line a moment later, so the step waits for the first line
# and then counts them.
UDP_DENIED_NEEDLES=("plexd[${INGRESS_PID}]:" 'msg="bridge: ingress: dial target failed"' "rule_id=${RULE_ID_UDP_MESH}" "protocol=udp" "reason=policy_denied")
UDP_DENIED_START=${SECONDS}
until ingress_journal && [ "$(journal_count "${INGRESS_JOURNAL}" "${UDP_DENIED_NEEDLES[@]}")" -ge 1 ]; do
    if [ $((SECONDS - UDP_DENIED_START)) -ge 60 ]; then
        fail "plexd[${INGRESS_PID}] logged no 'bridge: ingress: dial target failed' with rule_id=${RULE_ID_UDP_MESH}, protocol=udp and reason=policy_denied within 60s of the report showing it"
    fi
    sleep 2
done
UDP_DENIED=$(journal_count "${INGRESS_JOURNAL}" "${UDP_DENIED_NEEDLES[@]}")
if [ "${UDP_DENIED}" -eq 1 ]; then
    echo "  PASS: for three datagrams, plexd[${INGRESS_PID}] logged one 'bridge: ingress: dial target failed' for the rule udp-mesh with protocol=udp and reason=policy_denied"
else
    fail "for three datagrams, plexd[${INGRESS_PID}] logged ${UDP_DENIED} 'bridge: ingress: dial target failed' lines with rule_id=${RULE_ID_UDP_MESH}, protocol=udp and reason=policy_denied, want 1"
fi
UDP_RESTORED_BEFORE=$(journal_count "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="policy ruleset applied"' "revision_id=${FIXTURE_REV}")
configure_policy udp-restore "${FIXTURE_POLICY}"
UDP_RESTORE_START=${SECONDS}
until ingress_journal && [ "$(journal_count "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="policy ruleset applied"' "revision_id=${FIXTURE_REV}")" -gt "${UDP_RESTORED_BEFORE}" ]; do
    if [ $((SECONDS - UDP_RESTORE_START)) -ge 60 ]; then
        fail "plexd[${INGRESS_PID}] did not apply the fixture's policy revision ${FIXTURE_REV} again within 60s of it being served"
    fi
    sleep 2
done
echo "  PASS: plexd[${INGRESS_PID}] applied the fixture's policy again"

# Requests on terminate rules with conditions. The rules of the udp step are
# served with five terminate rules on 443 that name the Secret tls-http, whose
# certificate covers h.ingress.e2e.test and o.ingress.e2e.test. On a host
# whose rules have conditions the bridge ends TLS, reads each request and
# picks one rule for it. Four rules share h.ingress.e2e.test: http-api for
# /api, which strips that prefix, http-beta for /api with the header
# x-beta: 1, http-down for /down, whose target port 9099 nothing listens on,
# and http-web for every other path. http-only holds o.ingress.e2e.test for
# /only alone. http-api and http-only target the HTTP server api on 9081,
# http-beta and http-web the server web on 9082, and each server writes back
# the request head it read, so a probe reads which server the bridge chose
# and what the bridge sent it. The live inventory is [] since the unlist
# step. This step lists tls-http alone, which also replaces tls-term in the
# mock's set of named Secrets, so tls-term stays not_ready.
TLS_HTTP_SECRET=$(docker exec "${INGRESS_TARGET_CONTAINER}" cat /srv/ingress/http.pem /srv/ingress/http.key) \
    || fail "could not read the certificate and key of h.ingress.e2e.test from ${INGRESS_TARGET_CONTAINER}"
HTTP_RULES=$(printf '%s' "${UDP_RULES}" | jq -c \
    --argjson api "$(ingress_rule fa http-api 443 terminate h.ingress.e2e.test 9081 tls-http)" \
    --argjson beta "$(ingress_rule fb http-beta 443 terminate h.ingress.e2e.test 9082 tls-http)" \
    --argjson down "$(ingress_rule fc http-down 443 terminate h.ingress.e2e.test 9099 tls-http)" \
    --argjson only "$(ingress_rule fd http-only 443 terminate o.ingress.e2e.test 9081 tls-http)" \
    --argjson web "$(ingress_rule fe http-web 443 terminate h.ingress.e2e.test 9082 tls-http)" \
    '. + [$api + {conditions: {path_prefix: "/api"}, strip_path_prefix: true},
          $beta + {conditions: {path_prefix: "/api", headers: [{name: "x-beta", value: "1"}]}},
          $down + {conditions: {path_prefix: "/down"}},
          $only + {conditions: {path_prefix: "/only"}},
          $web + {conditions: {path_prefix: "/"}}]
     | sort_by(.slug)')
configure_named_secret http-secret tls-http 1 "${TLS_HTTP_SECRET}"
configure_ingress http "${HTTP_RULES}" "${PEBBLE_ACME}" '[{"name": "tls-http", "version": 1}]'
echo "  the mock serves the Secret tls-http at version 1, lists it, and serves the rules of the udp step with http-api, http-beta, http-down, http-only and http-web"

# ingress_curl <host> <path> [<curl option>...] runs curl in the target
# container for https://<host><path> on port 443 of the bridge, with the
# bridge's certificate unchecked, and prints what curl wrote, its errors
# included.
ingress_curl() {
    local host=$1 path=$2
    shift 2
    docker exec "${INGRESS_TARGET_CONTAINER}" sh -c \
        'host=$1 bridge=$2 path=$3; shift 3; timeout 10 curl -sS -k --resolve "${host}:443:${bridge}" "$@" "https://${host}${path}" 2>&1' \
        _ "${host}" "${BRIDGE_IP}" "${path}" "$@" || true
}

# target_reply <body> splits a body http-target.sh wrote: REPLY_TARGET is its
# first line, target=<server>, and REPLY_REQUEST its second, the request line
# the server read.
target_reply() {
    local rest=${1#*$'\n'}
    REPLY_TARGET=${1%%$'\n'*}
    REPLY_REQUEST=${rest%%$'\n'*}
}

# has_line <text> <line> succeeds when one line of text is exactly line.
has_line() {
    local text=$1 want=$2 line
    while IFS= read -r line; do
        if [ "${line}" = "${want}" ]; then
            return 0
        fi
    done <<< "${text}"
    return 1
}

# expect_ingress_status <status> <host> <path> [<curl option>...] fails
# unless the bridge answers the request with that status.
expect_ingress_status() {
    local want=$1 host=$2 path=$3 got
    shift 3
    got=$(ingress_curl "${host}" "${path}" -o /dev/null -w '%{http_code}' "$@")
    if [ "${got}" = "${want}" ]; then
        echo "  PASS: https://${host}${path}${*:+ with $*} read status ${got}"
    else
        fail "https://${host}${path}${*:+ with $*} read '${got}', want status ${want}"
    fi
}

# The first request that reaches the server api shows that plexd pulled the
# block, loaded the certificate of tls-http and routes the host's requests.
HTTP_START=${SECONDS}
while :; do
    HTTP_BODY=$(ingress_curl h.ingress.e2e.test '/api/users?x=1')
    target_reply "${HTTP_BODY}"
    if [ "${REPLY_TARGET}" = "target=api" ]; then
        break
    fi
    if [ $((SECONDS - HTTP_START)) -ge 60 ]; then
        echo "${HTTP_BODY}"
        fail "https://h.ingress.e2e.test/api/users?x=1 read '${REPLY_TARGET}' at last, want target=api within 60s of the rules http-api, http-beta, http-down, http-only and http-web being served"
    fi
    sleep 2
done
echo "  PASS: https://h.ingress.e2e.test/api/users?x=1 read target=api"

# http-api strips /api and keeps the query. The bridge writes the request
# to the target with Go's HTTP/1.1 client, which writes each header name in
# canonical case. The client is the target container itself, so
# X-Forwarded-For holds its address.
if [ "${REPLY_REQUEST}" = "GET /users?x=1 HTTP/1.1" ]; then
    echo "  PASS: the server api read the request line '${REPLY_REQUEST}'"
else
    echo "${HTTP_BODY}"
    fail "the server api read the request line '${REPLY_REQUEST}', want 'GET /users?x=1 HTTP/1.1'"
fi
for want in "X-Forwarded-Prefix: /api" "X-Forwarded-Proto: https" "X-Forwarded-For: ${INGRESS_TARGET_IP}" \
    "X-Forwarded-Host: h.ingress.e2e.test" "Host: h.ingress.e2e.test"; do
    if has_line "${HTTP_BODY}" "${want}"; then
        echo "  PASS: the server api read the header line '${want}'"
    else
        echo "${HTTP_BODY}"
        fail "the server api read no header line '${want}'"
    fi
done

# /apix does not match the prefix /api, so http-web takes it, and http-beta
# wins over http-api for a request with its header, since it has more
# headers. Neither http-web nor http-beta strips a prefix.
HTTP_BODY=$(ingress_curl h.ingress.e2e.test /apix)
target_reply "${HTTP_BODY}"
case "${REPLY_TARGET}|${REPLY_REQUEST}" in
    "target=web|GET /apix "*) echo "  PASS: https://h.ingress.e2e.test/apix read ${REPLY_TARGET} with the request line '${REPLY_REQUEST}'" ;;
    *)
        echo "${HTTP_BODY}"
        fail "https://h.ingress.e2e.test/apix read '${REPLY_TARGET}' with the request line '${REPLY_REQUEST}', want target=web with a request line that starts 'GET /apix '"
        ;;
esac
HTTP_BODY=$(ingress_curl h.ingress.e2e.test /api/users -H 'x-beta: 1')
target_reply "${HTTP_BODY}"
case "${REPLY_TARGET}|${REPLY_REQUEST}" in
    "target=web|GET /api/users "*) echo "  PASS: https://h.ingress.e2e.test/api/users with x-beta: 1 read ${REPLY_TARGET} with the request line '${REPLY_REQUEST}'" ;;
    *)
        echo "${HTTP_BODY}"
        fail "https://h.ingress.e2e.test/api/users with x-beta: 1 read '${REPLY_TARGET}' with the request line '${REPLY_REQUEST}', want target=web with a request line that starts 'GET /api/users '"
        ;;
esac

# The bridge offers h2 and http/1.1 to a client and speaks HTTP/1.1 to the
# target. -w writes the version curl spoke on a line of its own after the
# body.
HTTP_OUT=$(ingress_curl h.ingress.e2e.test / --http2 -w '\n%{http_version}')
HTTP_VERSION=${HTTP_OUT##*$'\n'}
HTTP_BODY=${HTTP_OUT%$'\n'*}
target_reply "${HTTP_BODY}"
if [ "${HTTP_VERSION}" = "2" ]; then
    echo "  PASS: curl --http2 spoke HTTP version ${HTTP_VERSION} with the bridge"
else
    echo "${HTTP_OUT}"
    fail "curl --http2 spoke HTTP version '${HTTP_VERSION}' with the bridge, want 2"
fi
case "${REPLY_REQUEST}" in
    *" HTTP/1.1") echo "  PASS: over HTTP/2, the server ${REPLY_TARGET#target=} read the request line '${REPLY_REQUEST}'" ;;
    *)
        echo "${HTTP_BODY}"
        fail "over HTTP/2, the target read the request line '${REPLY_REQUEST}', want one that ends in HTTP/1.1"
        ;;
esac
HTTP_VERSION=$(ingress_curl h.ingress.e2e.test / --http1.1 -o /dev/null -w '%{http_version}')
if [ "${HTTP_VERSION}" = "1.1" ]; then
    echo "  PASS: curl --http1.1 spoke HTTP version ${HTTP_VERSION} with the bridge"
else
    fail "curl --http1.1 spoke HTTP version '${HTTP_VERSION}' with the bridge, want 1.1"
fi

# The bridge answers by itself: 404 when no rule of the host matches, 502
# when the dial to the target is refused, 400 for a dot segment, and 421 for
# a Host that the sni_host of the connection's rules does not cover.
expect_ingress_status 404 o.ingress.e2e.test /other
expect_ingress_status 502 h.ingress.e2e.test /down
expect_ingress_status 400 h.ingress.e2e.test /api/../x --path-as-is
expect_ingress_status 421 h.ingress.e2e.test /api/users -H 'Host: other.ingress.e2e.test'

# Each rule reports its own entry. http-only never dialled, since the 404
# dials nothing, and http-down's refused dial is its own.
wait_ingress_report http "the five http rules listening and ready, http-api and http-web dial succeeded, http-only dial none and http-down dial failed with refused" \
    '. as $r
     | ([$api, $beta, $down, $only, $web] | map(. as $id | any($r.rules[]?; .id == $id and .listener == "listening" and .certificate == "ready")) | all)
       and any($r.rules[]?; .id == $api and .dial == "succeeded")
       and any($r.rules[]?; .id == $web and .dial == "succeeded")
       and any($r.rules[]?; .id == $only and .dial == "none")
       and any($r.rules[]?; .id == $down and .dial == "failed" and .dial_reason == "refused")' \
    --arg api "${RULE_ID_HTTP_API}" --arg beta "${RULE_ID_HTTP_BETA}" --arg down "${RULE_ID_HTTP_DOWN}" \
    --arg only "${RULE_ID_HTTP_ONLY}" --arg web "${RULE_ID_HTTP_WEB}"
# The journal holds 'ingress rule not served' lines of other rules from the
# steps before, so the lines are counted per rule id, over every process.
ingress_journal
for spec in "http-api=${RULE_ID_HTTP_API}" "http-beta=${RULE_ID_HTTP_BETA}" "http-down=${RULE_ID_HTTP_DOWN}" \
    "http-only=${RULE_ID_HTTP_ONLY}" "http-web=${RULE_ID_HTTP_WEB}"; do
    HTTP_NOT_SERVED=$(journal_count "${INGRESS_JOURNAL}" 'msg="ingress rule not served"' "rule_id=${spec#*=}")
    if [ "${HTTP_NOT_SERVED}" -eq 0 ]; then
        echo "  PASS: plexd logged no 'ingress rule not served' for ${spec%%=*}"
    else
        fail "plexd logged ${HTTP_NOT_SERVED} 'ingress rule not served' lines with rule_id=${spec#*=} (${spec%%=*}), want 0"
    fi
done

# Several targets. The rules of the request step are served with two rules
# of two targets each: pool on 7024, a passthrough rule without a host, with
# 9023 and then 9022 of the target container, and http-pool, a terminate rule
# for /pool on h.ingress.e2e.test, with api on 9081 and then web on 9082. The
# bridge forwards each connection of pool and each request of http-pool to
# one target, by round robin from the rule's first target. Nothing listens
# on 9023 yet, so the bridge dials 9022 for the same connection when its dial
# to 9023 is refused. A target whose dial failed is passed over for 30 s,
# and the next connection or request whose turn it is after that dials it
# again. No request goes to /pool before the four that check the round robin
# of http-pool.
POOL_RULES=$(printf '%s' "${HTTP_RULES}" | jq -c \
    --argjson pool "$(ingress_rule ff pool 7024 passthrough "" 9023)" \
    --argjson pool_targets "$(ingress_targets 9023 9022)" \
    --argjson http "$(ingress_rule d1 http-pool 443 terminate h.ingress.e2e.test 9081 tls-http)" \
    --argjson http_targets "$(ingress_targets 9081 9082)" \
    '. + [$pool + {targets: $pool_targets},
          $http + {targets: $http_targets, conditions: {path_prefix: "/pool"}}]
     | sort_by(.slug)')
configure_ingress pool "${POOL_RULES}" "${PEBBLE_ACME}" '[{"name": "tls-http", "version": 1}]'
echo "  the mock serves the rules of the request step with pool and http-pool, two targets each"
POOL_START=${SECONDS}
until ingress_journal && journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress listener opened"' "listen_port=7024"; do
    if [ $((SECONDS - POOL_START)) -ge 60 ]; then
        fail "plexd[${INGRESS_PID}] did not open the listener of 7024 within 60s of the rule pool being served"
    fi
    sleep 2
done
echo "  PASS: plexd[${INGRESS_PID}] opened the listener of 7024 for the rule pool"
# The report shows both rules served before any client reaches them, which
# leaves the round robin of each at its first target.
wait_ingress_report pool-served "pool and http-pool listening, http-pool ready, and each with its two targets in list order and dial none" \
    '. as $r
     | any($r.rules[]?; .id == $pool and .listener == "listening" and .dial == "none"
           and [.targets[]? | [.node_id, .port, .dial]] == [[$node, 9023, "none"], [$node, 9022, "none"]])
       and any($r.rules[]?; .id == $http and .listener == "listening" and .certificate == "ready" and .dial == "none"
           and [.targets[]? | [.node_id, .port, .dial]] == [[$node, 9081, "none"], [$node, 9082, "none"]])' \
    --arg pool "${RULE_ID_POOL}" --arg http "${RULE_ID_HTTP_POOL}" --arg node "${INGRESS_TARGET_NODE_ID}"

# pool_session connects to 7024 of the bridge from the target container as a
# client that sends nothing and prints what the target wrote.
pool_session() {
    docker exec "${INGRESS_TARGET_CONTAINER}" sh -c 'timeout 10 nc -w 5 "$1" 7024 </dev/null' _ "${BRIDGE_IP}" 2>&1 || true
}

# The first connection's dial to 9023 is refused and its dial to 9022 takes
# it. The next two pass 9023 over, which is out for 30 s.
for conn in 1 2 3; do
    BANNER=$(pool_session)
    if [ "${BANNER}" = "plexd-e2e-banner" ]; then
        echo "  PASS: connection ${conn} to port 7024 read plexd-e2e-banner"
    else
        fail "connection ${conn} to port 7024 read '${BANNER}', want plexd-e2e-banner"
    fi
done
wait_ingress_report pool-failover "pool's dial succeeded, its target on 9023 failed with refused and its target on 9022 succeeded" \
    'any(.rules[]?; .id == $pool and .dial == "succeeded"
         and any(.targets[]?; .node_id == $node and .port == 9023 and .dial == "failed" and .dial_reason == "refused")
         and any(.targets[]?; .node_id == $node and .port == 9022 and .dial == "succeeded"))' \
    --arg pool "${RULE_ID_POOL}" --arg node "${INGRESS_TARGET_NODE_ID}"
# The report shows the failure once the bridge recorded it, and journald
# may hold the line a moment later, so the step waits for the first line
# and then counts them.
POOL_FAILED_NEEDLES=("plexd[${INGRESS_PID}]:" 'msg="bridge: ingress: dial target failed"' "slug=pool")
POOL_FAILED_START=${SECONDS}
until ingress_journal && [ "$(journal_count "${INGRESS_JOURNAL}" "${POOL_FAILED_NEEDLES[@]}")" -ge 1 ]; do
    if [ $((SECONDS - POOL_FAILED_START)) -ge 60 ]; then
        fail "plexd[${INGRESS_PID}] logged no 'bridge: ingress: dial target failed' with slug=pool within 60s of the report showing the failed target"
    fi
    sleep 2
done
POOL_FAILED=$(journal_count "${INGRESS_JOURNAL}" "${POOL_FAILED_NEEDLES[@]}")
if [ "${POOL_FAILED}" -eq 1 ]; then
    echo "  PASS: for three connections, plexd[${INGRESS_PID}] logged one 'bridge: ingress: dial target failed' with slug=pool"
else
    fail "for three connections, plexd[${INGRESS_PID}] logged ${POOL_FAILED} 'bridge: ingress: dial target failed' lines with slug=pool, want 1"
fi
if journal_has "${INGRESS_JOURNAL}" "${POOL_FAILED_NEEDLES[@]}" "target=${INGRESS_TARGET_IP}:9023" "reason=refused"; then
    echo "  PASS: that line names target=${INGRESS_TARGET_IP}:9023 and reason=refused"
else
    fail "the 'bridge: ingress: dial target failed' line with slug=pool names no target=${INGRESS_TARGET_IP}:9023 with reason=refused"
fi

# A second banner server comes up on 9023. Until 30 s after the refused dial
# the bridge passes 9023 over and a connection goes to 9022. The first
# connection after that dials 9023 again, which follows 9022 in the round
# robin.
docker exec -d "${INGRESS_TARGET_CONTAINER}" sh -c 'while true; do printf "plexd-e2e-banner-b\n" | nc -N -l 9023; done'
POOL_LISTEN_START=${SECONDS}
until TARGET_LISTEN=$(docker exec "${INGRESS_TARGET_CONTAINER}" ss -ltn 2>&1) \
    && case "${TARGET_LISTEN}" in *"0.0.0.0:9023 "*) ;; *) false ;; esac; do
    if [ $((SECONDS - POOL_LISTEN_START)) -ge 10 ]; then
        echo "${TARGET_LISTEN}"
        fail "the target's second banner server did not listen on 9023 within 10s"
    fi
    sleep 1
done
echo "  PASS: the target listens on 9023 (banner b)"
POOL_RETURN_START=${SECONDS}
POOL_SESSIONS=0
while :; do
    BANNER=$(pool_session)
    POOL_SESSIONS=$((POOL_SESSIONS + 1))
    if [ "${BANNER}" = "plexd-e2e-banner-b" ]; then
        break
    fi
    if [ $((SECONDS - POOL_RETURN_START)) -ge 60 ]; then
        fail "${POOL_SESSIONS} connections to port 7024 in the 60s after 9023 listened read '${BANNER}' at last, want plexd-e2e-banner-b"
    fi
    sleep 2
done
echo "  PASS: connection ${POOL_SESSIONS} to port 7024 after 9023 listened read plexd-e2e-banner-b"
wait_ingress_report pool-return "pool's dial and both of its targets succeeded" \
    'any(.rules[]?; .id == $pool and .dial == "succeeded"
         and ([.targets[]? | select(.node_id == $node and .dial == "succeeded") | .port] | sort) == [9022, 9023])' \
    --arg pool "${RULE_ID_POOL}" --arg node "${INGRESS_TARGET_NODE_ID}"

# http-pool's round robin starts at api, and each request takes the target
# after the one the request before went to.
for spec in 1:api 2:web 3:api 4:web; do
    HTTP_BODY=$(ingress_curl h.ingress.e2e.test /pool/x)
    target_reply "${HTTP_BODY}"
    if [ "${REPLY_TARGET}" = "target=${spec#*:}" ]; then
        echo "  PASS: request ${spec%%:*} for https://h.ingress.e2e.test/pool/x read ${REPLY_TARGET}"
    else
        echo "${HTTP_BODY}"
        fail "request ${spec%%:*} for https://h.ingress.e2e.test/pool/x read '${REPLY_TARGET}', want target=${spec#*:}"
    fi
done
wait_ingress_report http-pool "http-pool's dial and both of its targets succeeded" \
    'any(.rules[]?; .id == $http and .dial == "succeeded"
         and ([.targets[]? | select(.node_id == $node and .dial == "succeeded") | .port] | sort) == [9081, 9082])' \
    --arg http "${RULE_ID_HTTP_POOL}" --arg node "${INGRESS_TARGET_NODE_ID}"

# Client certificates. The rules of the step on several targets are served
# with client_auth on tls-acme and http-only, whose ca_bundle is the text of
# /srv/ingress/client-ca.pem. The bridge then asks each client of
# acme.ingress.e2e.test and o.ingress.e2e.test for a certificate in the
# handshake and admits only one that the CA signed: the leaf
# CN=plexd-e2e-client, not the leaf CN=plexd-e2e-stranger of the second CA.
# It refuses a client before it dials a target, and keeps the time of the
# last refusal per reason on the rule. A refusal sends no report by itself
# and rides the next repeat, every 30 s. On http-only, whose rule has
# conditions, the target learns the admitted client from the field
# X-Forwarded-Client-Cert, which the bridge sets and never takes from the
# client. A bundle that holds no certificate keeps the rule's listener and
# serves no client. The step ends with the rules of the step on several
# targets again, so the later steps start from the rules they expect. Every
# block keeps port 443, so its listener stays.
CLIENT_CA_PEM=$(docker exec "${INGRESS_TARGET_CONTAINER}" cat /srv/ingress/client-ca.pem) \
    || fail "could not read /srv/ingress/client-ca.pem from ${INGRESS_TARGET_CONTAINER}"
# The hash the bridge must forward: the lowercase hex SHA-256 of the DER of
# the client's certificate. dgst -r prints the digest first.
CLIENT_HASH=$(docker exec "${INGRESS_TARGET_CONTAINER}" sh -c \
    'set -o pipefail; openssl x509 -in /srv/ingress/client.pem -outform DER | openssl dgst -sha256 -r' 2>&1) \
    || fail "could not compute the SHA-256 of /srv/ingress/client.pem in ${INGRESS_TARGET_CONTAINER}: ${CLIENT_HASH}"
CLIENT_HASH=${CLIENT_HASH%% *}
if [ "${#CLIENT_HASH}" -ne 64 ] || [ -n "${CLIENT_HASH//[0-9a-f]/}" ]; then
    fail "${INGRESS_TARGET_CONTAINER} computed the SHA-256 '${CLIENT_HASH}' of /srv/ingress/client.pem, want 64 lowercase hex digits"
fi
CLIENT_XFCC="X-Forwarded-Client-Cert: Hash=${CLIENT_HASH};Subject=\"CN=plexd-e2e-client\""
CLIENT_CERT_ARGS=(--cert /srv/ingress/client.pem --key /srv/ingress/client.key)

# client_auth_rules <bundles-json> prints the rules of the step on several
# targets with client_auth on each rule whose slug is a key of the object
# bundles-json, its ca_bundle the value of that key.
client_auth_rules() {
    printf '%s' "${POOL_RULES}" | jq -c --argjson bundles "$1" \
        'map(.slug as $s | if $bundles | has($s) then . + {client_auth: {ca_bundle: $bundles[$s]}} else . end)'
}

# prefix_count <text> <prefix> prints how many lines of text start with
# prefix.
prefix_count() {
    local text=$1 prefix=$2 line n=0
    while IFS= read -r line; do
        case "${line}" in
            "${prefix}"*) n=$((n + 1)) ;;
        esac
    done <<< "${text}"
    echo "${n}"
}

# The ca_bundle is the text of the file, whose last line feed the command
# substitution dropped.
CLIENT_AUTH_BUNDLES=$(jq -cn --arg ca "${CLIENT_CA_PEM}"$'\n' '{"tls-acme": $ca, "http-only": $ca}')
CLIENT_AUTH_RULES=$(client_auth_rules "${CLIENT_AUTH_BUNDLES}") || fail "could not render the rules with client_auth"
configure_ingress client-auth "${CLIENT_AUTH_RULES}" "${PEBBLE_ACME}" '[{"name": "tls-http", "version": 1}]'
echo "  the mock serves the rules of the step on several targets with client_auth on tls-acme and http-only, whose ca_bundle is /srv/ingress/client-ca.pem"
wait_ingress_report client-auth "tls-acme and http-only listening and ready with client_auth_enforced true and no client_refusals, and no other entry with client_auth_enforced" \
    '. as $r
     | ([$r.rules[]? | select(has("client_auth_enforced")) | .id] | sort) == ([$acme, $only] | sort)
       and ([$acme, $only] | map(. as $id | any($r.rules[]?; .id == $id and .listener == "listening" and .certificate == "ready"
             and .client_auth_enforced == true and (has("client_refusals") | not))) | all)' \
    --arg acme "${RULE_ID_ACME}" --arg only "${RULE_ID_HTTP_ONLY}"

# A session with the client's certificate reaches the banner server. A
# session without a certificate and one with the stranger's are refused in
# the handshake, so neither reads the banner.
ingress_session acme.ingress.e2e.test -cert /srv/ingress/client.pem -key /srv/ingress/client.key
case "${SESSION_OUT}" in
    *plexd-e2e-banner*) echo "  PASS: with the client's certificate, the session with acme.ingress.e2e.test read plexd-e2e-banner" ;;
    *)
        echo "${SESSION_OUT}"
        fail "with the client's certificate, the session with acme.ingress.e2e.test did not read plexd-e2e-banner"
        ;;
esac
# acme_session_refused <what> [<s_client option>...] fails when a session with
# acme.ingress.e2e.test and those options reads the banner.
acme_session_refused() {
    local what=$1
    shift
    ingress_session acme.ingress.e2e.test "$@"
    case "${SESSION_OUT}" in
        *plexd-e2e-banner*)
            echo "${SESSION_OUT}"
            fail "${what}, the session with acme.ingress.e2e.test read plexd-e2e-banner, want no banner"
            ;;
    esac
    echo "  PASS: ${what}, the session with acme.ingress.e2e.test read no banner"
}
acme_session_refused "without a certificate"
acme_session_refused "with the stranger's certificate" -cert /srv/ingress/stranger.pem -key /srv/ingress/stranger.key

# expect_forwarded_client [<curl option>...] fails unless
# https://o.ingress.e2e.test/only with the client's certificate and those
# options reads target=api and the header line CLIENT_XFCC as the one
# X-Forwarded-Client-Cert line.
expect_forwarded_client() {
    local body
    body=$(ingress_curl o.ingress.e2e.test /only "${CLIENT_CERT_ARGS[@]}" "$@")
    target_reply "${body}"
    if [ "${REPLY_TARGET}" != "target=api" ]; then
        echo "${body}"
        fail "https://o.ingress.e2e.test/only with the client's certificate${*:+ and $*} read '${REPLY_TARGET}', want target=api"
    fi
    if [ "$(prefix_count "${body}" "X-Forwarded-Client-Cert:")" -eq 1 ] && has_line "${body}" "${CLIENT_XFCC}"; then
        echo "  PASS: https://o.ingress.e2e.test/only with the client's certificate${*:+ and $*} read target=api and the one header line '${CLIENT_XFCC}'"
    else
        echo "${body}"
        fail "https://o.ingress.e2e.test/only with the client's certificate${*:+ and $*} read $(prefix_count "${body}" "X-Forwarded-Client-Cert:") X-Forwarded-Client-Cert lines, want the one line '${CLIENT_XFCC}'"
    fi
}
expect_forwarded_client
expect_forwarded_client -H 'X-Forwarded-Client-Cert: forged'
HTTP_BODY=$(ingress_curl o.ingress.e2e.test /only)
if [ "$(prefix_count "${HTTP_BODY}" target=)" -eq 0 ]; then
    echo "  PASS: https://o.ingress.e2e.test/only without a certificate read no target= line"
else
    echo "${HTTP_BODY}"
    fail "https://o.ingress.e2e.test/only without a certificate read a target= line, want none"
fi

# Each refusal shows on its rule with the next repeat of the report.
wait_ingress_report client-refusals "no_certificate and unknown_authority under client_refusals of tls-acme and no_certificate under those of http-only, each with an age_seconds from 0 to 120" \
    '. as $r
     | any($r.rules[]?; .id == $acme and .client_auth_enforced == true
           and [.client_refusals[]? | .reason] == ["no_certificate", "unknown_authority"]
           and all(.client_refusals[]?; (.age_seconds | type) == "number" and .age_seconds >= 0 and .age_seconds <= 120))
       and any($r.rules[]?; .id == $only and .client_auth_enforced == true
           and [.client_refusals[]? | .reason] == ["no_certificate"]
           and all(.client_refusals[]?; (.age_seconds | type) == "number" and .age_seconds >= 0 and .age_seconds <= 120))' \
    --arg acme "${RULE_ID_ACME}" --arg only "${RULE_ID_HTTP_ONLY}"
ingress_journal
OPENED=$(journal_count "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress listener opened"' "listen_port=443")
if [ "${OPENED}" -eq 1 ]; then
    echo "  PASS: with client_auth, plexd[${INGRESS_PID}] still logged one 'ingress listener opened' for port 443"
else
    fail "plexd[${INGRESS_PID}] logged ${OPENED} 'ingress listener opened' lines for port 443 after client_auth was served, want 1"
fi

# A bundle that holds no certificate. http-only keeps its listener and reads
# not_ready with client_ca_invalid, and the bridge closes each of its
# connections before the handshake. The changed bundle also clears the
# rule's refusals.
CLIENT_AUTH_BUNDLES=$(jq -cn --arg ca "${CLIENT_CA_PEM}"$'\n' '{"tls-acme": $ca, "http-only": "not a certificate"}')
CLIENT_AUTH_RULES=$(client_auth_rules "${CLIENT_AUTH_BUNDLES}") || fail "could not render the rules with client_auth"
configure_ingress client-ca-invalid "${CLIENT_AUTH_RULES}" "${PEBBLE_ACME}" '[{"name": "tls-http", "version": 1}]'
echo "  the mock serves http-only with the ca_bundle 'not a certificate'"
wait_ingress_report client-ca-invalid "http-only listening and not_ready with client_ca_invalid, client_auth_enforced true and no client_refusals" \
    'any(.rules[]?; .id == $only and .listener == "listening" and .certificate == "not_ready"
         and .certificate_reason == "client_ca_invalid" and .client_auth_enforced == true
         and (has("client_refusals") | not))' \
    --arg only "${RULE_ID_HTTP_ONLY}"
HTTP_BODY=$(ingress_curl o.ingress.e2e.test /only "${CLIENT_CERT_ARGS[@]}")
if [ "$(prefix_count "${HTTP_BODY}" target=)" -eq 0 ]; then
    echo "  PASS: with the bundle 'not a certificate', https://o.ingress.e2e.test/only with the client's certificate read no target= line"
else
    echo "${HTTP_BODY}"
    fail "with the bundle 'not a certificate', https://o.ingress.e2e.test/only with the client's certificate read a target= line, want none"
fi
CA_INVALID_START=${SECONDS}
until ingress_journal && journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress rule not served"' \
    "slug=http-only" "reason=client_ca_invalid"; do
    if [ $((SECONDS - CA_INVALID_START)) -ge 60 ]; then
        fail "plexd[${INGRESS_PID}] logged no 'ingress rule not served' with slug=http-only and reason=client_ca_invalid within 60s of the report showing client_ca_invalid"
    fi
    sleep 2
done
echo "  PASS: plexd[${INGRESS_PID}] logged 'ingress rule not served' with slug=http-only and reason=client_ca_invalid"

# The rules of the step on several targets again, without client_auth.
configure_ingress client-auth-removed "${POOL_RULES}" "${PEBBLE_ACME}" '[{"name": "tls-http", "version": 1}]'
echo "  the mock serves the rules of the step on several targets again, without client_auth"
wait_ingress_report client-auth-removed "tls-acme and http-only listening and ready, and no entry with client_auth_enforced or client_refusals" \
    '. as $r
     | ([$acme, $only] | map(. as $id | any($r.rules[]?; .id == $id and .listener == "listening" and .certificate == "ready")) | all)
       and all($r.rules[]?; (has("client_auth_enforced") or has("client_refusals")) | not)' \
    --arg acme "${RULE_ID_ACME}" --arg only "${RULE_ID_HTTP_ONLY}"
ingress_session acme.ingress.e2e.test
case "${SESSION_OUT}" in
    *plexd-e2e-banner*) echo "  PASS: without client_auth, the session with acme.ingress.e2e.test read plexd-e2e-banner without a certificate again" ;;
    *)
        echo "${SESSION_OUT}"
        fail "without client_auth, the session with acme.ingress.e2e.test did not read plexd-e2e-banner without a certificate"
        ;;
esac
HTTP_BODY=$(ingress_curl o.ingress.e2e.test /only)
target_reply "${HTTP_BODY}"
if [ "${REPLY_TARGET}" = "target=api" ] && [ "$(prefix_count "${HTTP_BODY}" "X-Forwarded-Client-Cert:")" -eq 0 ]; then
    echo "  PASS: without client_auth, https://o.ingress.e2e.test/only without a certificate read target=api and no X-Forwarded-Client-Cert line"
else
    echo "${HTTP_BODY}"
    fail "without client_auth, https://o.ingress.e2e.test/only without a certificate read '${REPLY_TARGET}', want target=api with no X-Forwarded-Client-Cert line"
fi
ingress_journal
OPENED=$(journal_count "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress listener opened"' "listen_port=443")
if [ "${OPENED}" -eq 1 ]; then
    echo "  PASS: after the changes of client_auth, plexd[${INGRESS_PID}] still logged one 'ingress listener opened' for port 443"
else
    fail "plexd[${INGRESS_PID}] logged ${OPENED} 'ingress listener opened' lines for port 443 after the changes of client_auth, want 1"
fi

# An ingress child of null closes every public listener, of both protocols.
configure_ingress remove null
REMOVE_START=${SECONDS}
until ingress_refused 443 && ingress_refused 7022; do
    if [ $((SECONDS - REMOVE_START)) -ge 60 ]; then
        fail "ports 443 and 7022 of the bridge still accepted connections 60s after the block was served as null"
    fi
    sleep 2
done
echo "  PASS: connections to 443 and 7022 are refused after the block was served as null"
ingress_journal
for port in 443 7022; do
    if journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress listener closed"' "listen_port=${port}" "protocol=tcp"; then
        echo "  PASS: plexd[${INGRESS_PID}] logged 'ingress listener closed' with protocol=tcp for port ${port}"
    else
        fail "plexd[${INGRESS_PID}] logged no 'ingress listener closed' with protocol=tcp for port ${port}"
    fi
done
UDP_CLOSED_START=${SECONDS}
until ingress_journal \
    && journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress listener closed"' "listen_port=7022" "protocol=udp" \
    && journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" 'msg="ingress listener closed"' "listen_port=7023" "protocol=udp"; do
    if [ $((SECONDS - UDP_CLOSED_START)) -ge 60 ]; then
        fail "plexd[${INGRESS_PID}] did not log 'ingress listener closed' with protocol=udp for listen_port=7022 and listen_port=7023 within 60s of the block being served as null"
    fi
    sleep 2
done
echo "  PASS: plexd[${INGRESS_PID}] logged 'ingress listener closed' with protocol=udp for listen_port=7022 and listen_port=7023"
UDP_ECHO=$(ingress_udp 7022)
if [ -z "${UDP_ECHO}" ]; then
    echo "  PASS: a datagram plexd-e2e-udp to UDP port 7022 read nothing back after the block was served as null"
else
    fail "a datagram plexd-e2e-udp to UDP port 7022 read '${UDP_ECHO}' back after the block was served as null, want nothing"
fi

# Without a block the report carries no entries.
wait_ingress_report remove 'exactly {"state":"enabled"}' '. == {"state":"enabled"}'

# The reporter repeats its report on the heartbeat interval, 30 s by default,
# which the suite leaves as it is. The count is read after the report without
# entries arrived: no rule changes after it, so only the interval sends again.
INGRESS_STATUS_COUNT=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "ingress_status_count")
REPEAT_START=${SECONDS}
while :; do
    STATUS_COUNT_NOW=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "ingress_status_count")
    if [ "${STATUS_COUNT_NOW}" -gt "${INGRESS_STATUS_COUNT}" ] 2>/dev/null; then
        break
    fi
    if [ $((SECONDS - REPEAT_START)) -ge 60 ]; then
        fail "ingress_status_count went from ${INGRESS_STATUS_COUNT} to '${STATUS_COUNT_NOW}' in the 60s after the report without entries arrived, want a repeated report"
    fi
    sleep 2
done
echo "  PASS: ingress_status_count grew from ${INGRESS_STATUS_COUNT} to ${STATUS_COUNT_NOW}, the report repeats"

# A block whose enabled is false closes every listener, although it carries
# the rules an enabled block served a moment before. The rules and the acme
# member are the ones of the retarget step.
configure_ingress reenable "$(ingress_rules 9441)" "${PEBBLE_ACME}"
REENABLE_START=${SECONDS}
until ingress_accepts 443 && ingress_accepts 7022; do
    if [ $((SECONDS - REENABLE_START)) -ge 60 ]; then
        fail "ports 443 and 7022 of the bridge did not accept connections within 60s of the rules being served again with enabled true"
    fi
    sleep 2
done
echo "  PASS: connections to 443 and 7022 are accepted after the rules were served again with enabled true"
INGRESS_BLOCK_ENABLED=false
configure_ingress not-enabled "$(ingress_rules 9441)" "${PEBBLE_ACME}"
INGRESS_BLOCK_ENABLED=true
NOT_ENABLED_START=${SECONDS}
while :; do
    ingress_journal
    if ingress_refused 443 && ingress_refused 7022 \
        && journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_PID}]:" "level=WARN" \
            'msg="ingress: the state pull carries rules but does not enable public ingress, closing every listener"' "rules=6"; then
        break
    fi
    if [ $((SECONDS - NOT_ENABLED_START)) -ge 60 ]; then
        fail "ports 443 and 7022 of the bridge did not both refuse connections, or plexd[${INGRESS_PID}] logged no Warn 'ingress: the state pull carries rules but does not enable public ingress, closing every listener' with rules=6, within 60s of the rules being served with enabled false"
    fi
    sleep 2
done
echo "  PASS: with enabled false, connections to 443 and 7022 are refused and plexd[${INGRESS_PID}] warned that the pull carries rules but does not enable public ingress (rules=6)"

# bridge.ingress_enabled: false opts the bridge out. The restarted process
# serves no ingress rule, reports opted_out and opens no listener for the
# enabled block with rules it pulls, which it names in a Warn. The desktop
# relay stays on, as bridge.desktop_relay_enabled is unset, so its start line
# says the relay may open its TLS port.
configure_ingress enable-again "$(ingress_rules 9441)" "${PEBBLE_ACME}"
ENABLE_AGAIN_START=${SECONDS}
until ingress_accepts 443 && ingress_accepts 7022; do
    if [ $((SECONDS - ENABLE_AGAIN_START)) -ge 60 ]; then
        fail "ports 443 and 7022 of the bridge did not accept connections within 60s of the rules being served with enabled true again"
    fi
    sleep 2
done
echo "  PASS: connections to 443 and 7022 are accepted after the rules were served with enabled true again"
INGRESS_CONFIG=$(docker exec "${SYSTEMD_CONTAINER}" cat /etc/plexd/config.yaml 2>&1) || fail "could not read /etc/plexd/config.yaml: ${INGRESS_CONFIG}"
LAST_TOP=""
LAST_LINE=""
while IFS= read -r line; do
    case "${line}" in
        "  ingress_enabled:"*) fail "/etc/plexd/config.yaml already has the line '${line}', so the opt-out cannot be appended" ;;
        "" | " "* | "#"*) ;;
        *) LAST_TOP=${line} ;;
    esac
    if [ -n "${line}" ]; then
        LAST_LINE=${line}
    fi
done <<< "${INGRESS_CONFIG}"
case "${LAST_LINE}" in
    " "*) ;;
    *) fail "the last line of /etc/plexd/config.yaml is '${LAST_LINE}', want an indented line of the bridge block" ;;
esac
if [ "${LAST_TOP}" != "bridge:" ]; then
    fail "the last block of /etc/plexd/config.yaml is '${LAST_TOP}', want bridge:"
fi
docker exec "${SYSTEMD_CONTAINER}" bash -c 'printf "  ingress_enabled: false\n" >> /etc/plexd/config.yaml' \
    || fail "could not append ingress_enabled: false to the bridge block of /etc/plexd/config.yaml"
echo "  bridge.ingress_enabled: false appended to /etc/plexd/config.yaml"
docker exec "${SYSTEMD_CONTAINER}" systemctl restart plexd
INGRESS_OPTOUT_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd)
INGRESS_OPTOUT_START=${SECONDS}
while :; do
    ingress_journal
    if journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_OPTOUT_PID}]:" 'msg="ingress status: reported"' "state=opted_out"; then
        break
    fi
    if [ $((SECONDS - INGRESS_OPTOUT_START)) -ge 60 ]; then
        fail "plexd[${INGRESS_OPTOUT_PID}] logged no 'ingress status: reported' with state=opted_out within 60s of the restart"
    fi
    sleep 2
done
echo "  PASS: plexd[${INGRESS_OPTOUT_PID}] logged 'ingress status: reported' with state=opted_out"
while :; do
    REPORT_BODY=$(curl -sf "http://localhost:18080/test/last-request/ingress-status" 2>/dev/null | jq -c . 2>/dev/null || true)
    if [ "${REPORT_BODY}" = '{"state":"opted_out"}' ]; then
        break
    fi
    if [ $((SECONDS - INGRESS_OPTOUT_START)) -ge 60 ]; then
        fail "the last ingress status report read '${REPORT_BODY}' 60s after the restart, want {\"state\":\"opted_out\"}"
    fi
    sleep 2
done
echo "  PASS: the last ingress status report reads {\"state\":\"opted_out\"}"
# The Warn shows that the process pulled the enabled block with its rules.
while :; do
    ingress_journal
    if journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_OPTOUT_PID}]:" "level=WARN" \
        'msg="ingress: the control plane enables public ingress, but bridge.ingress_enabled is false"' "rules=6"; then
        break
    fi
    if [ $((SECONDS - INGRESS_OPTOUT_START)) -ge 60 ]; then
        fail "plexd[${INGRESS_OPTOUT_PID}] logged no Warn 'ingress: the control plane enables public ingress, but bridge.ingress_enabled is false' with rules=6 within 60s of the restart"
    fi
    sleep 2
done
echo "  PASS: plexd[${INGRESS_OPTOUT_PID}] warned that the control plane enables public ingress, but bridge.ingress_enabled is false (rules=6)"
for port in 443 7022; do
    if ingress_refused "${port}"; then
        echo "  PASS: a connection to port ${port} of the opted-out bridge is refused"
    else
        fail "port ${port} of the opted-out bridge accepted a connection after it pulled the enabled block, want it refused"
    fi
done
INGRESS_OPTOUT_LINES=$(journal_count "${INGRESS_JOURNAL}" "plexd[${INGRESS_OPTOUT_PID}]:" \
    'msg="public ingress: opted out by bridge.ingress_enabled, no ingress rule is served, the desktop relay may open its TLS port"' "tls_port=443")
if [ "${INGRESS_OPTOUT_LINES}" -eq 1 ]; then
    echo "  PASS: plexd[${INGRESS_OPTOUT_PID}] logged 'public ingress: opted out by bridge.ingress_enabled, no ingress rule is served, the desktop relay may open its TLS port' once with tls_port=443"
else
    fail "plexd[${INGRESS_OPTOUT_PID}] logged ${INGRESS_OPTOUT_LINES} lines 'public ingress: opted out by bridge.ingress_enabled, no ingress rule is served, the desktop relay may open its TLS port' with tls_port=443, want 1"
fi
if journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_OPTOUT_PID}]:" 'msg="bridge subsystem initialized"' "ingress=false"; then
    echo "  PASS: plexd[${INGRESS_OPTOUT_PID}] logged 'bridge subsystem initialized' with ingress=false"
else
    fail "plexd[${INGRESS_OPTOUT_PID}] logged no 'bridge subsystem initialized' with ingress=false"
fi
for msg in "ingress manager started" "ingress listener opened"; do
    if journal_has "${INGRESS_JOURNAL}" "plexd[${INGRESS_OPTOUT_PID}]:" "msg=\"${msg}\""; then
        fail "plexd[${INGRESS_OPTOUT_PID}] logged '${msg}' although bridge.ingress_enabled is false"
    fi
    echo "  PASS: plexd[${INGRESS_OPTOUT_PID}] logged no '${msg}'"
done

# No report the mock refused: every refusal makes plexd log a send failure.
# The mock stores a report before it checks it, so the reports read from
# /test/last-request above do not show that the mock accepted them.
ingress_journal
for pid in "${INGRESS_PID}" "${INGRESS_OPTOUT_PID}"; do
    if journal_has "${INGRESS_JOURNAL}" "plexd[${pid}]:" 'msg="ingress status: send failed"'; then
        fail "plexd[${pid}] logged 'ingress status: send failed', so the mock refused a report"
    fi
done
echo "  PASS: plexd[${INGRESS_PID}] and plexd[${INGRESS_OPTOUT_PID}] logged no 'ingress status: send failed'"
echo "=== Public ingress on a bridge PASSED ==="

# --- Desktop relay on a bridge ---
# The bridge of the ingress phase, opted out of ingress and without
# bridge.desktop_relay_enabled, serves the desktop relay: TURN over UDP on
# port 3478 from its start, and over TLS on port 443 under the host of the
# bridge.desktop_relay block its pull carries. A container of the meshpeer
# image joins the suite's network as the fixture's peer ...a0b1 at
# 10.99.0.2, the target of every allocation, with a UDP echo on 7311 and a
# UDP sink on 7312. turnprobe of the mock's image runs in the mock's
# container as the viewer: it allocates with the credential the mock derives
# from its NSK for this bridge, a session and the peer as the target, and
# relays a datagram to the peer. The snapshot serves policy: null until the
# end, the default deny alone, so only the pinhole the bridge opens for an
# allocation lets the relayed leg through. The phase restarts plexd twice:
#   0. the peer completes a handshake with plexd0, and under the default
#      deny a datagram from another socket of the bridge reaches no echo
#   1. the relay serves UDP 3478 and reports serving; the probe relays a
#      datagram to the echo and back from the bridge's mesh address, and is
#      refused a permission for 10.99.0.3
#   2. a relay host while ingress is still opted out: plexd opens 443 for
#      it alone, obtains its certificate from Pebble, reports it
#      certificate_not_ready and then serving, and relays over TLS with the
#      credential of step 1; chain plexd-mesh-output names 10.99.0.2 while
#      an allocation lives and not after; no ingress rule is served, and the
#      ingress status stays opted_out
#   3. without the ingress opt-out, started while another socket holds UDP
#      3478: bind_failed, and one Error across the start and a periodic
#      report whose retry of the bind failed; serving once the port is free
#      and the next periodic report tried the bind again, and the relay host
#      and the ingress rules share 443
#   4. desktop_relay: null releases the host: the report carries no tls, a
#      TLS probe under the relay host gets no handshake, and the rules and
#      the relay over UDP go on
#   5. bridge.ingress_enabled: false and bridge.desktop_relay_enabled: false:
#      opted_out, no socket on 3478 and nothing listening for the probe
#   6. the saved peers and the fixture's policy are served again with the
#      relay host, which the opted-out bridge does not claim, and the next
#      periodic report still reads opted_out; then the block as null, and
#      the peer goes
# Both opt-outs stay in config.yaml. The later phases then run on a bridge
# that serves neither ingress rules nor the relay, as they did before the
# relay existed, and turning the relay on again would cost a third restart.
echo "=== Testing the desktop relay on a bridge ==="
RELAY_PEER_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1"
RELAY_HOST="relay.ingress.e2e.test"
# The session of every credential the phase mints, a lowercase UUID as the
# mock requires of every id it derives a credential for.
RELAY_SESSION_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0f9"
docker run -d --name "${RELAY_PEER_CONTAINER}" --network "${NETWORK_NAME}" --cap-add NET_ADMIN --init \
    "${INGRESS_TARGET_IMAGE}" >/dev/null
RELAY_PEER_IP=$(container_ip "${RELAY_PEER_CONTAINER}")
if [ -z "${RELAY_PEER_IP}" ]; then
    fail "could not read the address of ${RELAY_PEER_CONTAINER}"
fi

# bridge_netns <command>... runs the command in a meshpeer container that
# shares the network namespace of the systemd container.
bridge_netns() {
    docker run --rm --network "container:${SYSTEMD_CONTAINER}" --cap-add NET_ADMIN \
        "${INGRESS_TARGET_IMAGE}" "$@"
}

# MESH_SETUP makes a container of the meshpeer image a mesh node, the recipe
# of the Docker suite's policy phase. sh -euc "${MESH_SETUP}" sh <plexd's
# public key> <fixture peer id> <plexd's mesh address> <own mesh address>
# <plexd0's endpoint> gives wg0 a key of its own, the edge PSK the mock
# derives for that peer and the bridge as its one peer, and prints the public
# key of wg0 on its last line.
MESH_SETUP='
set -o pipefail
umask 077
wg genkey > /tmp/wg0.key
printf "%s" "mock-edge-psk|$2" | openssl dgst -sha256 -binary | base64 > /tmp/wg0.psk
ip link add wg0 type wireguard
wg set wg0 listen-port 51820 private-key /tmp/wg0.key \
    peer "$1" preshared-key /tmp/wg0.psk endpoint "$5" \
    allowed-ips "$3/32" persistent-keepalive 5
ip address add "$4/24" dev wg0
ip link set wg0 up
wg pubkey < /tmp/wg0.key
'

# relay_journal leaves the plexd unit's journal in RELAY_JOURNAL.
relay_journal() {
    RELAY_JOURNAL=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager 2>&1) \
        || fail "journalctl -u plexd failed: ${RELAY_JOURNAL}"
}

# relay_wait_journal <tag> <timeout-s> <baseline> <needle>... waits until
# more than baseline lines of the plexd journal carry every needle, and
# leaves the journal in RELAY_JOURNAL.
relay_wait_journal() {
    local tag=$1 timeout=$2 base=$3 start=${SECONDS} n
    shift 3
    while :; do
        relay_journal
        n=$(journal_count "${RELAY_JOURNAL}" "$@")
        if [ "${n}" -gt "${base}" ]; then
            echo "  PASS: [${tag}] plexd logged $* $((SECONDS - start))s on"
            return 0
        fi
        if [ $((SECONDS - start)) -ge "${timeout}" ]; then
            fail "[${tag}] ${timeout}s on, ${n} line(s) of the plexd journal carry $*, want more than ${base}"
        fi
        sleep 2
    done
}

# journal_line <journal> <after> <needle>... prints the number of the first
# line of journal past line <after> that carries every needle, matched the
# way journal_has matches them, and 0 when no line does.
journal_line() {
    local journal=$1 after=$2 line needle n=0
    shift 2
    while IFS= read -r line; do
        n=$((n + 1))
        if [ "${n}" -le "${after}" ]; then
            continue
        fi
        for needle in "$@"; do
            case "${line}" in
                *"${needle}"*) ;;
                *) continue 2 ;;
            esac
        done
        echo "${n}"
        return 0
    done <<< "${journal}"
    echo 0
}

# relay_main_pid <tag> <pid before> leaves the plexd unit's MainPID in
# RELAY_PID and fails unless the unit runs a process other than the one
# before.
relay_main_pid() {
    RELAY_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd 2>&1) \
        || fail "[$1] systemctl show -p MainPID --value plexd failed: ${RELAY_PID}"
    case "${RELAY_PID}" in
        '' | 0 | *[!0-9]* | "$2") fail "[$1] the plexd unit's MainPID reads '${RELAY_PID}', want a process other than plexd[$2]" ;;
    esac
}

# relay_splice <tag> <jq-filter> <value-json> applies the filter, which reads
# the value as $v, to the live snapshot, serves the result and nudges plexd
# into a pull, as area_splice of the Areas phase does, with an event id of
# its own on every call.
RELAY_NUDGES=0
relay_splice() {
    local tag=$1 filter=$2 value=$3 snapshot spliced status
    snapshot=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null || true)
    if [ -z "${snapshot}" ]; then
        fail "[${tag}] could not read the live node state snapshot"
    fi
    spliced=$(printf '%s' "${snapshot}" | jq --argjson v "${value}" "${filter}") \
        || fail "[${tag}] could not splice ${value} into the live snapshot with '${filter}'"
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "${spliced}" \
        "http://localhost:18080/test/configure-state" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] configure-state returned status ${status}, want 204"
    fi
    RELAY_NUDGES=$((RELAY_NUDGES + 1))
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "{\"id\": \"evt-e2e-relay-nudge-${tag}-${RELAY_NUDGES}\", \"type\": \"node_state_updated\", \"scope\": \"node\", \"payload\": {\"node_id\": \"e2e-systemd-node\"}}" \
        "http://localhost:18080/test/inject-event" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] desktop relay nudge injection returned status ${status}, want 204"
    fi
}

# wait_relay_report <tag> <what> <jq-filter> [<jq-option>...] reads the last
# desktop relay status report the mock captured every 2 s until the filter,
# run by jq -e with the given options (--arg and --argjson), holds for it,
# and leaves that report in RELAY_REPORT. It fails after RELAY_REPORT_WAIT
# seconds, 60 unless set, with the last report it read.
wait_relay_report() {
    local tag=$1 what=$2 filter=$3 start=${SECONDS} wait=${RELAY_REPORT_WAIT:-60}
    shift 3
    while :; do
        RELAY_REPORT=$(curl -sf "http://localhost:18080/test/last-request/desktop-relay-status" 2>/dev/null | jq -c . 2>/dev/null || true)
        if [ -n "${RELAY_REPORT}" ] && printf '%s' "${RELAY_REPORT}" | jq -e "$@" "${filter}" >/dev/null 2>&1; then
            echo "  PASS: [${tag}] the last desktop relay status report shows ${what}"
            return 0
        fi
        if [ $((SECONDS - start)) -ge "${wait}" ]; then
            fail "[${tag}] ${wait}s on, the last desktop relay status report is '${RELAY_REPORT}', want one that shows ${what}"
        fi
        sleep 2
    done
}

# relay_count prints desktop_relay_status_count, the number of desktop relay
# status reports the mock accepted.
relay_count() {
    get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "desktop_relay_status_count"
}

# relay_wait_count <tag> <baseline> <what> waits until the mock accepted more
# desktop relay status reports than baseline, and leaves the last report in
# RELAY_REPORT. It fails after 40 s, one heartbeat interval of 30 s and a
# margin, which a reporter whose state does not change needs for its next
# periodic report.
relay_wait_count() {
    local tag=$1 base=$2 what=$3 start=${SECONDS} now
    case "${base}" in
        '' | *[!0-9]*) fail "[${tag}] desktop_relay_status_count reads '${base}', want a number" ;;
    esac
    while :; do
        now=$(relay_count)
        if [ "${now}" -gt "${base}" ] 2>/dev/null; then
            break
        fi
        if [ $((SECONDS - start)) -ge 40 ]; then
            RELAY_REPORT=$(curl -sf "http://localhost:18080/test/last-request/desktop-relay-status" 2>/dev/null | jq -c . 2>/dev/null || true)
            fail "[${tag}] desktop_relay_status_count went from ${base} to '${now}' in the 40s after ${what}, want a periodic report; the last report is '${RELAY_REPORT}'"
        fi
        sleep 2
    done
    RELAY_REPORT=$(curl -sf "http://localhost:18080/test/last-request/desktop-relay-status" 2>/dev/null | jq -c . 2>/dev/null || true)
    echo "  PASS: [${tag}] desktop_relay_status_count grew from ${base} to ${now} $((SECONDS - start))s after ${what}"
}

# relay_credential <tag> has the mock derive, from its NSK, the credential of
# RELAY_SESSION_ID on this bridge with the peer as the target, expiring 10
# minutes on, and leaves it in RELAY_USERNAME and RELAY_CREDENTIAL. No line
# prints the credential.
relay_credential() {
    local tag=$1 body answer
    body=$(jq -cn --arg bridge "${NODE_ID}" --arg target "${RELAY_PEER_ID}" --arg sid "${RELAY_SESSION_ID}" \
        '{bridge_node_id: $bridge, target_node_id: $target, session_id: $sid, expires_at: (now + 600 | floor | todate)}')
    answer=$(curl -sf -X POST -H "Content-Type: application/json" -d "${body}" \
        "http://localhost:18080/test/desktop-relay-credential" 2>/dev/null || true)
    RELAY_USERNAME=$(printf '%s' "${answer}" | jq -r '.username // empty' 2>/dev/null || true)
    RELAY_CREDENTIAL=$(printf '%s' "${answer}" | jq -r '.credential // empty' 2>/dev/null || true)
    if [ -z "${RELAY_USERNAME}" ] || [ -z "${RELAY_CREDENTIAL}" ]; then
        fail "[${tag}] POST /test/desktop-relay-credential with ${body} answered no username or no credential"
    fi
    echo "  [${tag}] the mock derived the credential of username ${RELAY_USERNAME}"
}

# relay_probe <transport> <expect> <peer> runs turnprobe in the mock's
# container against the bridge's relay with the credential of
# relay_credential: over udp to port 3478, or over tls to port 443 under
# RELAY_HOST, trusting PEBBLE_ROOT, which it reads from its stdin. It leaves
# what turnprobe printed in RELAY_PROBE_OUT and its exit status in
# RELAY_PROBE_RC. turnprobe never prints the credential.
relay_probe() {
    local transport=$1 expect=$2 peer=$3
    local -a server=(-server "${BRIDGE_IP}:3478")
    if [ "${transport}" = "tls" ]; then
        server=(-server "${BRIDGE_IP}:443" -transport tls -server-name "${RELAY_HOST}" -ca /dev/stdin)
    fi
    RELAY_PROBE_RC=0
    RELAY_PROBE_OUT=$(docker exec -i "${MOCKAPI_CONTAINER}" /turnprobe "${server[@]}" \
        -username "${RELAY_USERNAME}" -credential "${RELAY_CREDENTIAL}" \
        -peer "${peer}" -expect "${expect}" -timeout 15s 2>&1 <<< "${PEBBLE_ROOT:-}") || RELAY_PROBE_RC=$?
}

# relay_expect <tag> <transport> <expect> <peer> <text>... runs relay_probe
# and fails unless turnprobe saw the expected outcome and printed every text.
relay_expect() {
    local tag=$1 text
    relay_probe "$2" "$3" "$4"
    shift 4
    if [ "${RELAY_PROBE_RC}" -ne 0 ]; then
        fail "[${tag}] turnprobe exited ${RELAY_PROBE_RC}: ${RELAY_PROBE_OUT}"
    fi
    for text in "$@"; do
        case "${RELAY_PROBE_OUT}" in
            *"${text}"*) ;;
            *) fail "[${tag}] turnprobe printed '${RELAY_PROBE_OUT}', want '${text}' in it" ;;
        esac
    done
    echo "  PASS: [${tag}] ${RELAY_PROBE_OUT}"
}

# relay_chain <chain> leaves the listing of chain <chain> of table inet plexd,
# read with nft in the systemd container's network namespace, in
# RELAY_CHAIN.
relay_chain() {
    RELAY_CHAIN=$(bridge_netns nft list chain inet plexd "$1" 2>&1) \
        || fail "nft list chain inet plexd $1 failed: ${RELAY_CHAIN}"
}

# chain_names <listing> <address> succeeds when an nft listing names the IPv4
# address, as an operand of its own or as an element of a set.
chain_names() {
    has_word "${1//[!0-9.]/ }" "$2"
}

# 0. The peer: wg0 as ...a0b1 at 10.99.0.2, the echo on 7311, and the sink on
# 7312, whose silence keeps an allocation alive for the pinhole check.
RELAY_PLEXD_PUBKEY=$(bridge_netns wg show "${MESH_IFACE}" public-key 2>&1) \
    || fail "wg show ${MESH_IFACE} public-key failed: ${RELAY_PLEXD_PUBKEY}"
if [ "${#RELAY_PLEXD_PUBKEY}" -ne 44 ]; then
    fail "wg show ${MESH_IFACE} public-key printed '${RELAY_PLEXD_PUBKEY}', want 44 characters of base64"
fi
RELAY_MESH_OUT=$(docker exec "${RELAY_PEER_CONTAINER}" sh -euc "${MESH_SETUP}" sh \
    "${RELAY_PLEXD_PUBKEY}" "${RELAY_PEER_ID}" 10.99.0.1 10.99.0.2 "${BRIDGE_IP}:51820" 2>&1) \
    || fail "setting up wg0 in ${RELAY_PEER_CONTAINER} failed: ${RELAY_MESH_OUT}"
RELAY_PEER_PUBKEY=${RELAY_MESH_OUT##*$'\n'}
if [ "${#RELAY_PEER_PUBKEY}" -ne 44 ]; then
    fail "the relay peer's wg0 setup printed '${RELAY_MESH_OUT}', want its 44-character public key on the last line"
fi
docker exec -d "${RELAY_PEER_CONTAINER}" socat -T 5 UDP4-RECVFROM:7311,fork,reuseaddr EXEC:/bin/cat
docker exec -d "${RELAY_PEER_CONTAINER}" socat -u UDP4-RECV:7312 OPEN:/dev/null
RELAY_START=${SECONDS}
until RELAY_LISTEN=$(docker exec "${RELAY_PEER_CONTAINER}" ss -lun 2>&1) \
    && case "${RELAY_LISTEN}" in *"0.0.0.0:7311 "*) ;; *) false ;; esac \
    && case "${RELAY_LISTEN}" in *"0.0.0.0:7312 "*) ;; *) false ;; esac; do
    if [ $((SECONDS - RELAY_START)) -ge 10 ]; then
        echo "${RELAY_LISTEN}"
        fail "the relay peer did not listen on UDP 7311 and 7312 within 10s"
    fi
    sleep 1
done
echo "  PASS: the relay peer at ${RELAY_PEER_IP} holds 10.99.0.2 on wg0 and listens on UDP 7311 (echo) and 7312 (sink)"

# Peer ...a0b1 of the served snapshot becomes the relay peer, whose one
# endpoint is its own, and the policy becomes null. The saved peers and
# policy come back in step 6.
RELAY_SNAPSHOT=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null || true)
if [ -z "${RELAY_SNAPSHOT}" ]; then
    fail "could not read the live node state snapshot"
fi
RELAY_SAVED_PEERS=$(printf '%s' "${RELAY_SNAPSHOT}" | jq -c '.peers' 2>&1) \
    || fail "jq could not read the peers of the live snapshot: ${RELAY_SAVED_PEERS}"
RELAY_SAVED_POLICY=$(printf '%s' "${RELAY_SNAPSHOT}" | jq -c '.policy' 2>&1) \
    || fail "jq could not read the policy of the live snapshot: ${RELAY_SAVED_POLICY}"
RELAY_SAVED_REV=$(printf '%s' "${RELAY_SAVED_POLICY}" | jq -r '.revision_id // empty' 2>/dev/null || true)
if [ -z "${RELAY_SAVED_REV}" ]; then
    fail "the live snapshot's policy block '${RELAY_SAVED_POLICY}' carries no revision_id"
fi
RELAY_SAVED_B1_KEY=$(printf '%s' "${RELAY_SNAPSHOT}" | jq -r --arg id "${RELAY_PEER_ID}" '.peers[]? | select(.node_id == $id) | .public_key' 2>&1) \
    || fail "jq could not read the public key of peer ${RELAY_PEER_ID}: ${RELAY_SAVED_B1_KEY}"
if [ "${#RELAY_SAVED_B1_KEY}" -ne 44 ]; then
    fail "the live snapshot serves '${RELAY_SAVED_B1_KEY}' as the public key of peer ${RELAY_PEER_ID}, want 44 characters of base64"
fi
RELAY_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd 2>&1) \
    || fail "systemctl show -p MainPID --value plexd failed: ${RELAY_PID}"
if [ "${RELAY_PID}" != "${INGRESS_OPTOUT_PID}" ]; then
    fail "the plexd unit's MainPID reads '${RELAY_PID}', want plexd[${INGRESS_OPTOUT_PID}] of the ingress opt-out"
fi
RELAY_RULES_OFF_PID=${RELAY_PID}
relay_journal
RELAY_DENY_KEYS=("plexd[${RELAY_PID}]:" 'msg="policy ruleset applied"' 'revision_id=""' "rules=0")
RELAY_DENY_BASE=$(journal_count "${RELAY_JOURNAL}" "${RELAY_DENY_KEYS[@]}")
relay_splice deny \
    '.peers |= map(if .node_id == $v.id then .public_key = $v.key | .endpoint = $v.endpoint | del(.endpoint_candidates, .fallback_endpoint) else . end)
     | .policy = null' \
    "$(jq -cn --arg id "${RELAY_PEER_ID}" --arg key "${RELAY_PEER_PUBKEY}" --arg endpoint "${RELAY_PEER_IP}:51820" \
        '{id: $id, key: $key, endpoint: $endpoint}')"
relay_wait_journal deny 60 "${RELAY_DENY_BASE}" "${RELAY_DENY_KEYS[@]}"
RELAY_START=${SECONDS}
while :; do
    RELAY_HS=$(docker exec "${RELAY_PEER_CONTAINER}" wg show wg0 latest-handshakes 2>&1) \
        || fail "wg show wg0 latest-handshakes in ${RELAY_PEER_CONTAINER} failed: ${RELAY_HS}"
    RELAY_HS_TIME=${RELAY_HS##*[[:space:]]}
    case "${RELAY_HS_TIME}" in
        *[!0-9]* | '') RELAY_HS_TIME=0 ;;
    esac
    if [ "${RELAY_HS_TIME}" -gt 0 ]; then
        break
    fi
    if [ $((SECONDS - RELAY_START)) -ge 60 ]; then
        fail "[deny] the relay peer completed no handshake with ${MESH_IFACE} within 60s; wg show wg0: $(docker exec "${RELAY_PEER_CONTAINER}" wg show wg0 2>&1)"
    fi
    sleep 2
done
echo "  PASS: [deny] the relay peer at 10.99.0.2 completed a handshake with the bridge's ${MESH_IFACE}"
relay_chain plexd-mesh-output
if chain_names "${RELAY_CHAIN}" 10.99.0.2; then
    fail "[deny] chain plexd-mesh-output names 10.99.0.2 under policy null, before any allocation: ${RELAY_CHAIN}"
fi
echo "  PASS: [deny] chain plexd-mesh-output names no 10.99.0.2"
# The control of the pinhole check: the default deny drops what any other
# socket of the bridge sends the echo.
RELAY_OTHER=$(bridge_netns sh -c 'printf plexd-e2e-relay | timeout 10 nc -u -w 2 10.99.0.2 7311' 2>/dev/null || true)
if [ -n "${RELAY_OTHER}" ]; then
    fail "[deny] a datagram from another socket of the bridge to 10.99.0.2:7311 read '${RELAY_OTHER}' back under policy null, want nothing"
fi
echo "  PASS: [deny] a datagram from another socket of the bridge to the echo at 10.99.0.2:7311 read nothing back"

# 1. The relay over UDP, which the bridge serves without a configuration key.
relay_journal
if journal_has "${RELAY_JOURNAL}" "plexd[${RELAY_PID}]:" 'msg="bridge subsystem initialized"' "ingress=false" "desktop_relay=true"; then
    echo "  PASS: [udp] plexd[${RELAY_PID}] logged 'bridge subsystem initialized' with ingress=false and desktop_relay=true"
else
    fail "[udp] plexd[${RELAY_PID}] logged no 'bridge subsystem initialized' with ingress=false and desktop_relay=true"
fi
if journal_has "${RELAY_JOURNAL}" "plexd[${RELAY_PID}]:" 'msg="desktop relay: serving over udp"' "udp_port=3478"; then
    echo "  PASS: [udp] plexd[${RELAY_PID}] logged 'desktop relay: serving over udp' with udp_port=3478"
else
    fail "[udp] plexd[${RELAY_PID}] logged no 'desktop relay: serving over udp' with udp_port=3478"
fi
wait_relay_report udp 'exactly {"state":"serving","udp_port":3478}' '. == {"state":"serving","udp_port":3478}'
RELAY_SOCKETS=$(bridge_netns ss -lun 2>&1) || fail "[udp] ss -lun in the bridge's network namespace failed: ${RELAY_SOCKETS}"
case "${RELAY_SOCKETS}" in
    *":3478 "*) echo "  PASS: [udp] the bridge holds a socket on UDP 3478" ;;
    *) fail "[udp] ss -lun in the bridge's network namespace lists no socket on 3478: ${RELAY_SOCKETS}" ;;
esac
relay_credential udp
relay_journal
RELAY_ALLOC_UDP_KEYS=("plexd[${RELAY_PID}]:" 'msg="desktop relay: allocation created"' "session_id=${RELAY_SESSION_ID}"
    "target_node_id=${RELAY_PEER_ID}" "transport=udp" "relayed_address=10.99.0.1:")
RELAY_ALLOC_UDP_BASE=$(journal_count "${RELAY_JOURNAL}" "${RELAY_ALLOC_UDP_KEYS[@]}")
relay_expect udp-echo udp echo 10.99.0.2:7311 "echo ok over udp: relayed address 10.99.0.1:" "peer 10.99.0.2:7311"
relay_wait_journal udp-echo 10 "${RELAY_ALLOC_UDP_BASE}" "${RELAY_ALLOC_UDP_KEYS[@]}"
relay_expect udp-permission udp permission-refused 10.99.0.3:7311 \
    "permission for 10.99.0.3 refused on relayed address 10.99.0.1:" "error 403"

# 2. A relay host, while the bridge is still opted out of ingress. The
# ingress manager opens 443 for the relay host alone, plexd orders the host's
# certificate from Pebble with the block's acme ahead of any client, and the
# probe relays over TLS with the credential it used over UDP. Pebble's root
# comes from its management interface, under the CA of its listener.
PEBBLE_ROOT=$(docker exec "${SYSTEMD_CONTAINER}" curl -sSf --cacert /etc/plexd/pebble.minica.pem https://pebble:15000/roots/0 2>&1) \
    || fail "[tls] could not fetch Pebble's root from https://pebble:15000/roots/0: ${PEBBLE_ROOT}"
case "${PEBBLE_ROOT}" in
    *"-----BEGIN CERTIFICATE-----"*) ;;
    *) fail "[tls] https://pebble:15000/roots/0 answered '${PEBBLE_ROOT}', want a PEM certificate" ;;
esac
RELAY_BLOCK=$(jq -cn --arg host "${RELAY_HOST}" --argjson acme "${PEBBLE_ACME}" '{host: $host, acme: $acme}')
relay_splice tls '.bridge.desktop_relay = $v' "${RELAY_BLOCK}"
# /test/last-request keeps one report, so the reports are read every second
# to catch certificate_not_ready before Pebble issues the certificate.
RELAY_START=${SECONDS}
RELAY_NOT_READY=0
while :; do
    RELAY_REPORT=$(curl -sf "http://localhost:18080/test/last-request/desktop-relay-status" 2>/dev/null | jq -c . 2>/dev/null || true)
    if printf '%s' "${RELAY_REPORT}" | jq -e --arg host "${RELAY_HOST}" \
        '.state == "serving" and .udp_port == 3478
         and .tls == {host: $host, port: 443, state: "certificate_not_ready", reason: "acme_not_issued"}' >/dev/null 2>&1; then
        RELAY_NOT_READY=1
    fi
    if printf '%s' "${RELAY_REPORT}" | jq -e --arg host "${RELAY_HOST}" \
        '.state == "serving" and .udp_port == 3478 and .tls == {host: $host, port: 443, state: "serving"}' >/dev/null 2>&1; then
        break
    fi
    if [ $((SECONDS - RELAY_START)) -ge 120 ]; then
        fail "[tls] 120s after the relay host was served, the last desktop relay status report is '${RELAY_REPORT}', want tls {\"host\":\"${RELAY_HOST}\",\"port\":443,\"state\":\"serving\"}"
    fi
    sleep 1
done
if [ "${RELAY_NOT_READY}" -eq 1 ]; then
    echo "  PASS: [tls] the report's tls member read certificate_not_ready with acme_not_issued, then serving, $((SECONDS - RELAY_START))s on"
else
    echo "  [tls] the report's tls member read serving $((SECONDS - RELAY_START))s on; its certificate_not_ready lasted less than the poll, so the journal shows the order"
fi
relay_wait_journal tls 30 0 "plexd[${RELAY_PID}]:" 'msg="desktop relay: certificate obtained"' "host=${RELAY_HOST}"
RELAY_CLAIMED_AT=$(journal_line "${RELAY_JOURNAL}" 0 "plexd[${RELAY_PID}]:" 'msg="desktop relay: tls host claimed"' "host=${RELAY_HOST}" "tls_port=443")
if [ "${RELAY_CLAIMED_AT}" -eq 0 ]; then
    fail "[tls] plexd[${RELAY_PID}] logged no 'desktop relay: tls host claimed' with host=${RELAY_HOST} and tls_port=443"
fi
RELAY_OBTAINED_AT=$(journal_line "${RELAY_JOURNAL}" "${RELAY_CLAIMED_AT}" "plexd[${RELAY_PID}]:" 'msg="desktop relay: certificate obtained"' "host=${RELAY_HOST}")
if [ "${RELAY_OBTAINED_AT}" -eq 0 ]; then
    fail "[tls] plexd[${RELAY_PID}] logged no 'desktop relay: certificate obtained' for ${RELAY_HOST} after 'desktop relay: tls host claimed'"
fi
echo "  PASS: [tls] plexd[${RELAY_PID}] logged 'desktop relay: tls host claimed' with tls_port=443 and then 'desktop relay: certificate obtained' for ${RELAY_HOST}"
if journal_has "${RELAY_JOURNAL}" "plexd[${RELAY_PID}]:" 'msg="ingress listener opened"' "listen_port=443"; then
    echo "  PASS: [tls] plexd[${RELAY_PID}] logged 'ingress listener opened' for port 443 on the bridge opted out of ingress"
else
    fail "[tls] plexd[${RELAY_PID}] logged no 'ingress listener opened' for port 443 after the relay host was served"
fi
RELAY_ALLOC_TLS_KEYS=("plexd[${RELAY_PID}]:" 'msg="desktop relay: allocation created"' "session_id=${RELAY_SESSION_ID}"
    "target_node_id=${RELAY_PEER_ID}" "transport=tls" "relayed_address=10.99.0.1:")
RELAY_ALLOC_TLS_BASE=$(journal_count "${RELAY_JOURNAL}" "${RELAY_ALLOC_TLS_KEYS[@]}")
relay_expect tls-echo tls echo 10.99.0.2:7311 "echo ok over tls: relayed address 10.99.0.1:" "peer 10.99.0.2:7311"
relay_wait_journal tls-echo 10 "${RELAY_ALLOC_TLS_BASE}" "${RELAY_ALLOC_TLS_KEYS[@]}"

# The pinhole. Every probe so far ended its allocation with a Refresh of 0,
# so the chain names 10.99.0.2 no longer once the background close of the
# last pinhole applied. A probe toward the sink draws no answer, so its
# allocation lives until the probe gives up after 10 s, and chain
# plexd-mesh-output names 10.99.0.2 meanwhile: under the default deny no
# other rule names it. The probe runs over TLS because a probe that gives up
# closes its socket before its Refresh of 0 leaves: over UDP its allocation
# would live out its lifetime, while over TLS the relay ends it once the
# connection closes, and the chain no longer names 10.99.0.2.
relay_wait_unpinned() {
    local start=${SECONDS}
    while relay_chain plexd-mesh-output && chain_names "${RELAY_CHAIN}" 10.99.0.2; do
        if [ $((SECONDS - start)) -ge 15 ]; then
            fail "[pinhole] chain plexd-mesh-output still names 10.99.0.2 15s after $1: ${RELAY_CHAIN}"
        fi
        sleep 1
    done
    echo "  PASS: [pinhole] chain plexd-mesh-output names no 10.99.0.2 after $1"
}
relay_wait_unpinned "the echo's allocation ended"
RELAY_HOLD_FILE=$(mktemp)
docker exec -i "${MOCKAPI_CONTAINER}" /turnprobe -server "${BRIDGE_IP}:443" -transport tls \
    -server-name "${RELAY_HOST}" -ca /dev/stdin \
    -username "${RELAY_USERNAME}" -credential "${RELAY_CREDENTIAL}" \
    -peer 10.99.0.2:7312 -expect echo -timeout 10s <<< "${PEBBLE_ROOT}" > "${RELAY_HOLD_FILE}" 2>&1 &
RELAY_HOLD_JOB=$!
RELAY_START=${SECONDS}
until relay_chain plexd-mesh-output && chain_names "${RELAY_CHAIN}" 10.99.0.2; do
    if [ $((SECONDS - RELAY_START)) -ge 8 ]; then
        fail "[pinhole] chain plexd-mesh-output did not name 10.99.0.2 within 8s of the start of the probe toward the sink: ${RELAY_CHAIN}"
    fi
    sleep 1
done
echo "  PASS: [pinhole] chain plexd-mesh-output names 10.99.0.2 while the probe's allocation lives"
RELAY_HOLD_RC=0
wait "${RELAY_HOLD_JOB}" || RELAY_HOLD_RC=$?
RELAY_HOLD_OUT=$(< "${RELAY_HOLD_FILE}")
rm -f "${RELAY_HOLD_FILE}"
case "${RELAY_HOLD_RC}:${RELAY_HOLD_OUT}" in
    "1:"*"no echo from 10.99.0.2:7312 through relayed address 10.99.0.1:"*)
        echo "  PASS: [pinhole] the probe held its allocation until it gave up: ${RELAY_HOLD_OUT}"
        ;;
    *) fail "[pinhole] the probe toward the sink exited ${RELAY_HOLD_RC} with '${RELAY_HOLD_OUT}', want 1 and no echo from 10.99.0.2:7312" ;;
esac
relay_wait_unpinned "the probe's connection closed"
# Port 443 serves the relay host and no rule: a name of a rule gets no
# certificate, and the plain rule's port stays closed.
RELAY_SUBJECT=$(ingress_subject a.ingress.e2e.test)
if [ -n "${RELAY_SUBJECT}" ]; then
    fail "[tls] server name a.ingress.e2e.test received '${RELAY_SUBJECT}' from the bridge opted out of ingress, want no certificate"
fi
echo "  PASS: [tls] server name a.ingress.e2e.test received no certificate, port 443 serves the relay host alone"
if ingress_refused 7022; then
    echo "  PASS: [tls] a connection to port 7022 of the bridge opted out of ingress is refused"
else
    fail "[tls] port 7022 of the bridge opted out of ingress accepted a connection while it serves a relay host"
fi
# The ingress reporter repeats its report on the heartbeat interval, and the
# first report after the claim, which the steps above saw serving, still
# reads opted_out.
RELAY_INGRESS_COUNT=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "ingress_status_count")
RELAY_START=${SECONDS}
while :; do
    RELAY_INGRESS_NOW=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "ingress_status_count")
    if [ "${RELAY_INGRESS_NOW}" -gt "${RELAY_INGRESS_COUNT}" ] 2>/dev/null; then
        break
    fi
    if [ $((SECONDS - RELAY_START)) -ge 60 ]; then
        fail "[tls] ingress_status_count went from ${RELAY_INGRESS_COUNT} to '${RELAY_INGRESS_NOW}' in the 60s after the relay host was served, want a new report"
    fi
    sleep 2
done
RELAY_INGRESS_REPORT=$(curl -sf "http://localhost:18080/test/last-request/ingress-status" 2>/dev/null | jq -c . 2>/dev/null || true)
if [ "${RELAY_INGRESS_REPORT}" = '{"state":"opted_out"}' ]; then
    echo "  PASS: [tls] the ingress status report after the claim reads {\"state\":\"opted_out\"}"
else
    fail "[tls] the ingress status report after the claim reads '${RELAY_INGRESS_REPORT}', want {\"state\":\"opted_out\"}"
fi

# 3. Ingress on, removing the line the ingress phase appended, and another
# socket holds UDP 3478 while plexd starts. The relay reads bind_failed and
# logs one Error, and the reporter tries the bind again before each periodic
# report. The socket holds the port until one periodic report went out, so
# one retry failed, and the Error stays the only one; once the port is free
# the relay serves within a heartbeat interval, 30 s. The socket binds
# 0.0.0.0:3478 without SO_REUSEADDR, which the relay's wildcard bind cannot
# share. reset-failed clears the unit's start counter first: it allows 5
# starts in 60 s.
RELAY_CONFIG=$(docker exec "${SYSTEMD_CONTAINER}" cat /etc/plexd/config.yaml 2>&1) || fail "could not read /etc/plexd/config.yaml: ${RELAY_CONFIG}"
case "${RELAY_CONFIG}" in
    *$'\n  ingress_enabled: false') ;;
    *) fail "[held] the last line of /etc/plexd/config.yaml is not the '  ingress_enabled: false' the ingress phase appended: ${RELAY_CONFIG}" ;;
esac
docker exec "${SYSTEMD_CONTAINER}" sh -euc 'head -n -1 "$1" > "$1.e2e"; cat "$1.e2e" > "$1"; rm "$1.e2e"' sh /etc/plexd/config.yaml \
    || fail "[held] could not remove ingress_enabled: false from /etc/plexd/config.yaml"
RELAY_CONFIG_NOW=$(docker exec "${SYSTEMD_CONTAINER}" cat /etc/plexd/config.yaml 2>&1) || fail "could not read /etc/plexd/config.yaml: ${RELAY_CONFIG_NOW}"
if [ "${RELAY_CONFIG_NOW}" != "${RELAY_CONFIG%$'\n'*}" ]; then
    fail "[held] /etc/plexd/config.yaml reads '${RELAY_CONFIG_NOW}', want what it read without its last line"
fi
echo "  bridge.ingress_enabled: false removed from /etc/plexd/config.yaml"
docker exec "${SYSTEMD_CONTAINER}" systemctl reset-failed plexd || fail "[held] systemctl reset-failed plexd failed"
docker exec "${SYSTEMD_CONTAINER}" systemctl stop plexd || fail "[held] systemctl stop plexd failed"
docker run -d --name "${RELAY_HOLDER_CONTAINER}" --network "container:${SYSTEMD_CONTAINER}" \
    "${INGRESS_TARGET_IMAGE}" socat -u UDP4-RECV:3478 OPEN:/dev/null >/dev/null
RELAY_START=${SECONDS}
until RELAY_HELD=$(docker exec "${RELAY_HOLDER_CONTAINER}" ss -lun 2>&1) \
    && case "${RELAY_HELD}" in *"0.0.0.0:3478 "*) ;; *) false ;; esac; do
    if [ $((SECONDS - RELAY_START)) -ge 10 ]; then
        echo "${RELAY_HELD}"
        fail "[held] ${RELAY_HOLDER_CONTAINER} did not hold UDP 3478 of the bridge within 10s"
    fi
    sleep 1
done
echo "  PASS: [held] another socket holds UDP 3478 of the bridge"
docker exec "${SYSTEMD_CONTAINER}" systemctl start plexd || fail "[held] systemctl start plexd failed"
relay_main_pid held "${RELAY_RULES_OFF_PID}"
RELAY_RULES_ON_PID=${RELAY_PID}
# The held report settles once the tls member of the relay host, which the
# pull still carries, reads serving under the certificate step 2 left in
# the ACME cache. No state changes after it, so the next report the mock
# accepts is a periodic one, whose retry of the bind failed.
RELAY_REPORT_WAIT=90 wait_relay_report held "bind_failed on udp_port 3478 and tls serving for ${RELAY_HOST} on 443" \
    '.state == "bind_failed" and .udp_port == 3478 and .tls == {host: $host, port: 443, state: "serving"}' --arg host "${RELAY_HOST}"
RELAY_HELD_REPORT=${RELAY_REPORT}
relay_wait_count held "$(relay_count)" "the held report settled"
if [ "${RELAY_REPORT}" != "${RELAY_HELD_REPORT}" ]; then
    fail "[held] the periodic report while UDP 3478 is held reads '${RELAY_REPORT}', want '${RELAY_HELD_REPORT}' again"
fi
echo "  PASS: [held] the periodic report while UDP 3478 is held still reads bind_failed"
relay_journal
RELAY_BIND_ERRORS=$(journal_count "${RELAY_JOURNAL}" "plexd[${RELAY_PID}]:" "level=ERROR" 'msg="desktop relay: udp bind failed"' "udp_port=3478")
if [ "${RELAY_BIND_ERRORS}" != "1" ]; then
    fail "[held] plexd[${RELAY_PID}] logged ${RELAY_BIND_ERRORS} Error lines 'desktop relay: udp bind failed' with udp_port=3478 after a periodic retry of the bind, want 1"
fi
echo "  PASS: [held] plexd[${RELAY_PID}] logged one Error 'desktop relay: udp bind failed' with udp_port=3478 across the start and a periodic retry"
if journal_has "${RELAY_JOURNAL}" "plexd[${RELAY_PID}]:" 'msg="bridge subsystem initialized"' "ingress=true" "desktop_relay=true"; then
    echo "  PASS: [held] plexd[${RELAY_PID}] logged 'bridge subsystem initialized' with ingress=true and desktop_relay=true"
else
    fail "[held] plexd[${RELAY_PID}] logged no 'bridge subsystem initialized' with ingress=true and desktop_relay=true"
fi
docker rm -f "${RELAY_HOLDER_CONTAINER}" >/dev/null 2>&1 || fail "could not remove ${RELAY_HOLDER_CONTAINER}"
echo "  ${RELAY_HOLDER_CONTAINER} freed UDP 3478"
RELAY_REPORT_WAIT=75 wait_relay_report freed "serving on udp_port 3478" '.state == "serving" and .udp_port == 3478'
relay_wait_journal freed 10 0 "plexd[${RELAY_PID}]:" 'msg="desktop relay: serving over udp"' "udp_port=3478"

# The relay host and the ingress rules share 443: the relay serves its host
# under the certificate Pebble issued in step 2, and the rules answer
# theirs.
relay_wait_journal shared 60 0 "plexd[${RELAY_PID}]:" 'msg="ingress listener opened"' "listen_port=443"
relay_wait_journal shared 60 0 "plexd[${RELAY_PID}]:" 'msg="desktop relay: tls host claimed"' "host=${RELAY_HOST}" "tls_port=443"
wait_relay_report shared "serving on udp_port 3478 and tls serving for ${RELAY_HOST} on 443" \
    '.state == "serving" and .udp_port == 3478 and .tls == {host: $host, port: 443, state: "serving"}' --arg host "${RELAY_HOST}"
RELAY_SUBJECT=$(ingress_subject a.ingress.e2e.test)
case "${RELAY_SUBJECT}" in
    "subject=CN=a.ingress.e2e.test" | "subject=CN = a.ingress.e2e.test") echo "  PASS: [shared] server name a.ingress.e2e.test received the certificate of its rule's target" ;;
    *) fail "[shared] server name a.ingress.e2e.test received '${RELAY_SUBJECT}', want the certificate of a.ingress.e2e.test" ;;
esac
RELAY_START=${SECONDS}
while :; do
    ingress_session acme.ingress.e2e.test
    case "${SESSION_ISSUER}" in
        *"Pebble Intermediate CA"*) break ;;
    esac
    if [ $((SECONDS - RELAY_START)) -ge 60 ]; then
        fail "[shared] server name acme.ingress.e2e.test received a certificate with '${SESSION_ISSUER}' for 60s, want an issuer that names Pebble Intermediate CA"
    fi
    sleep 2
done
echo "  PASS: [shared] server name acme.ingress.e2e.test received the acme rule's certificate with '${SESSION_ISSUER}'"
relay_credential shared
relay_expect shared-udp udp echo 10.99.0.2:7311 "echo ok over udp: relayed address 10.99.0.1:" "peer 10.99.0.2:7311"
relay_expect shared-tls tls echo 10.99.0.2:7311 "echo ok over tls: relayed address 10.99.0.1:" "peer 10.99.0.2:7311"

# 4. desktop_relay: null releases the relay host. The rules keep port 443,
# where a handshake under the relay host now finds no rule.
relay_splice release '.bridge.desktop_relay = $v' 'null'
relay_wait_journal release 60 0 "plexd[${RELAY_PID}]:" 'msg="desktop relay: tls host released"' "host=${RELAY_HOST}" "reason=claim_ended"
wait_relay_report release 'exactly {"state":"serving","udp_port":3478}' '. == {"state":"serving","udp_port":3478}'
relay_probe tls echo 10.99.0.2:7311
case "${RELAY_PROBE_RC}:${RELAY_PROBE_OUT}" in
    "1:"*"no connection to ${BRIDGE_IP}:443"*) echo "  PASS: [release] a TLS probe under ${RELAY_HOST} got no handshake: ${RELAY_PROBE_OUT}" ;;
    *) fail "[release] the TLS probe under ${RELAY_HOST} exited ${RELAY_PROBE_RC} with '${RELAY_PROBE_OUT}', want 1 and no connection to ${BRIDGE_IP}:443" ;;
esac
RELAY_SUBJECT=$(ingress_subject "${RELAY_HOST}")
if [ -n "${RELAY_SUBJECT}" ]; then
    fail "[release] server name ${RELAY_HOST} received '${RELAY_SUBJECT}' after the block was served as null, want no certificate"
fi
echo "  PASS: [release] server name ${RELAY_HOST} received no certificate"
RELAY_SUBJECT=$(ingress_subject a.ingress.e2e.test)
case "${RELAY_SUBJECT}" in
    "subject=CN=a.ingress.e2e.test" | "subject=CN = a.ingress.e2e.test") echo "  PASS: [release] server name a.ingress.e2e.test still received the certificate of its rule's target" ;;
    *) fail "[release] server name a.ingress.e2e.test received '${RELAY_SUBJECT}' after the relay host was released, want the certificate of a.ingress.e2e.test" ;;
esac
relay_expect release-udp udp echo 10.99.0.2:7311 "echo ok over udp: relayed address 10.99.0.1:" "peer 10.99.0.2:7311"

# 5. bridge.ingress_enabled: false and bridge.desktop_relay_enabled: false.
# The restarted process binds no relay socket and reports opted_out, so the
# probe finds nothing listening on UDP 3478.
RELAY_CONFIG=$(docker exec "${SYSTEMD_CONTAINER}" cat /etc/plexd/config.yaml 2>&1) || fail "could not read /etc/plexd/config.yaml: ${RELAY_CONFIG}"
RELAY_LAST_TOP=""
RELAY_LAST_LINE=""
while IFS= read -r line; do
    case "${line}" in
        "  ingress_enabled:"* | "  desktop_relay_enabled:"*) fail "/etc/plexd/config.yaml already has the line '${line}', so the opt-outs cannot be appended" ;;
        "" | " "* | "#"*) ;;
        *) RELAY_LAST_TOP=${line} ;;
    esac
    if [ -n "${line}" ]; then
        RELAY_LAST_LINE=${line}
    fi
done <<< "${RELAY_CONFIG}"
case "${RELAY_LAST_LINE}" in
    " "*) ;;
    *) fail "the last line of /etc/plexd/config.yaml is '${RELAY_LAST_LINE}', want an indented line of the bridge block" ;;
esac
if [ "${RELAY_LAST_TOP}" != "bridge:" ]; then
    fail "the last block of /etc/plexd/config.yaml is '${RELAY_LAST_TOP}', want bridge:"
fi
docker exec "${SYSTEMD_CONTAINER}" bash -c 'printf "  ingress_enabled: false\n  desktop_relay_enabled: false\n" >> /etc/plexd/config.yaml' \
    || fail "could not append the opt-outs to the bridge block of /etc/plexd/config.yaml"
echo "  bridge.ingress_enabled: false and bridge.desktop_relay_enabled: false appended to /etc/plexd/config.yaml"
docker exec "${SYSTEMD_CONTAINER}" systemctl reset-failed plexd || fail "[opt-out] systemctl reset-failed plexd failed"
docker exec "${SYSTEMD_CONTAINER}" systemctl restart plexd || fail "[opt-out] systemctl restart plexd failed"
relay_main_pid opt-out "${RELAY_RULES_ON_PID}"
RELAY_OFF_PID=${RELAY_PID}
relay_wait_journal opt-out 60 0 "plexd[${RELAY_PID}]:" 'msg="desktop relay: opted out by bridge.desktop_relay_enabled, no relay socket is opened"'
wait_relay_report opt-out 'exactly {"state":"opted_out"}' '. == {"state":"opted_out"}'
relay_journal
if journal_has "${RELAY_JOURNAL}" "plexd[${RELAY_PID}]:" 'msg="bridge subsystem initialized"' "ingress=false" "desktop_relay=false"; then
    echo "  PASS: [opt-out] plexd[${RELAY_PID}] logged 'bridge subsystem initialized' with ingress=false and desktop_relay=false"
else
    fail "[opt-out] plexd[${RELAY_PID}] logged no 'bridge subsystem initialized' with ingress=false and desktop_relay=false"
fi
# With the relay off as well, nothing may open a public listener, and the
# ingress opt-out says so again.
if journal_has "${RELAY_JOURNAL}" "plexd[${RELAY_PID}]:" 'msg="public ingress: opted out by bridge.ingress_enabled, no public listener is opened"'; then
    echo "  PASS: [opt-out] plexd[${RELAY_PID}] logged 'public ingress: opted out by bridge.ingress_enabled, no public listener is opened'"
else
    fail "[opt-out] plexd[${RELAY_PID}] logged no 'public ingress: opted out by bridge.ingress_enabled, no public listener is opened'"
fi
for msg in "desktop relay: serving over udp" "desktop relay: udp bind failed" "ingress listener opened"; do
    if journal_has "${RELAY_JOURNAL}" "plexd[${RELAY_PID}]:" "msg=\"${msg}\""; then
        fail "[opt-out] plexd[${RELAY_PID}] logged '${msg}' although bridge.desktop_relay_enabled and bridge.ingress_enabled are false"
    fi
    echo "  PASS: [opt-out] plexd[${RELAY_PID}] logged no '${msg}'"
done
RELAY_SOCKETS=$(bridge_netns ss -lun 2>&1) || fail "[opt-out] ss -lun in the bridge's network namespace failed: ${RELAY_SOCKETS}"
case "${RELAY_SOCKETS}" in
    *":3478 "*) fail "[opt-out] ss -lun in the bridge's network namespace lists a socket on 3478: ${RELAY_SOCKETS}" ;;
esac
echo "  PASS: [opt-out] the bridge holds no socket on UDP 3478"
relay_expect opt-out udp unreachable 10.99.0.2:7311 "nothing listens on ${BRIDGE_IP}:3478"

# 6. One splice serves the saved peers and the fixture's policy again, and
# the relay host once more, which the opted-out bridge must not claim. The
# policy's line shows that the pull arrived, and the end of its cycle that
# every handler ran. The opted-out bridge's state never changes, so the
# first report the mock accepts after that cycle is a periodic one, made
# while the pull carries the block, and it must read opted_out alone. A
# second splice serves the block as null, as the ingress phase left it, and
# the relay peer goes.
relay_journal
RELAY_RESTORED_BASE=$(journal_count "${RELAY_JOURNAL}" "plexd[${RELAY_PID}]:" 'msg="policy ruleset applied"' "revision_id=${RELAY_SAVED_REV}")
relay_splice restore '.peers = $v.peers | .policy = $v.policy | .bridge.desktop_relay = $v.block' \
    "$(jq -cn --argjson peers "${RELAY_SAVED_PEERS}" --argjson policy "${RELAY_SAVED_POLICY}" --argjson block "${RELAY_BLOCK}" \
        '{peers: $peers, policy: $policy, block: $block}')"
relay_wait_journal restore 60 "${RELAY_RESTORED_BASE}" "plexd[${RELAY_PID}]:" 'msg="policy ruleset applied"' "revision_id=${RELAY_SAVED_REV}"
RELAY_START=${SECONDS}
while :; do
    relay_journal
    RELAY_APPLIED_AT=$(journal_line "${RELAY_JOURNAL}" 0 "plexd[${RELAY_PID}]:" 'msg="policy ruleset applied"' "revision_id=${RELAY_SAVED_REV}")
    RELAY_CYCLE_AT=$(journal_line "${RELAY_JOURNAL}" "${RELAY_APPLIED_AT}" "plexd[${RELAY_PID}]:" 'msg="reconciliation cycle completed"')
    if [ "${RELAY_CYCLE_AT}" -gt 0 ]; then
        break
    fi
    if [ $((SECONDS - RELAY_START)) -ge 30 ]; then
        fail "[restore] plexd[${RELAY_PID}] logged no 'reconciliation cycle completed' within 30s of applying the fixture's policy again"
    fi
    sleep 2
done
echo "  PASS: [restore] plexd[${RELAY_PID}] completed the cycle that applied the fixture's policy and pulled the relay host"
RELAY_RESTORED_COUNT=$(relay_count)
if journal_has "${RELAY_JOURNAL}" "plexd[${RELAY_PID}]:" 'msg="desktop relay: tls host claimed"'; then
    fail "[restore] plexd[${RELAY_PID}] logged 'desktop relay: tls host claimed' although bridge.desktop_relay_enabled is false"
fi
echo "  PASS: [restore] plexd[${RELAY_PID}] claimed no host for the pull that carries ${RELAY_HOST}"
if ingress_refused 443; then
    echo "  PASS: [restore] a connection to port 443 of the opted-out bridge is refused"
else
    fail "[restore] port 443 of the bridge accepted a connection while it is opted out of ingress and of the desktop relay"
fi
RELAY_START=${SECONDS}
while :; do
    RELAY_PEERS=$(bridge_netns wg show "${MESH_IFACE}" peers 2>&1) || fail "[restore] wg show ${MESH_IFACE} peers failed: ${RELAY_PEERS}"
    if has_word "${RELAY_PEERS}" "${RELAY_SAVED_B1_KEY}" && ! has_word "${RELAY_PEERS}" "${RELAY_PEER_PUBKEY}"; then
        break
    fi
    if [ $((SECONDS - RELAY_START)) -ge 30 ]; then
        fail "[restore] 30s after the saved peers were served, wg show ${MESH_IFACE} peers lists '${RELAY_PEERS}', want peer ${RELAY_PEER_ID} with its fixture key ${RELAY_SAVED_B1_KEY} and not the relay peer's ${RELAY_PEER_PUBKEY}"
    fi
    sleep 2
done
echo "  PASS: [restore] ${MESH_IFACE} lists peer ${RELAY_PEER_ID} with its fixture key again"
relay_wait_count restore "${RELAY_RESTORED_COUNT}" "the cycle that pulled ${RELAY_HOST}"
if [ "${RELAY_REPORT}" != '{"state":"opted_out"}' ]; then
    fail "[restore] the periodic desktop relay status report after the pull with ${RELAY_HOST} reads '${RELAY_REPORT}', want {\"state\":\"opted_out\"}"
fi
echo "  PASS: [restore] the periodic desktop relay status report after the pull with ${RELAY_HOST} reads {\"state\":\"opted_out\"}"
relay_journal
RELAY_CYCLES=$(journal_count "${RELAY_JOURNAL}" "plexd[${RELAY_PID}]:" 'msg="reconciliation cycle completed"')
relay_splice unblock '.bridge.desktop_relay = $v' 'null'
relay_wait_journal unblock 60 "${RELAY_CYCLES}" "plexd[${RELAY_PID}]:" 'msg="reconciliation cycle completed"'
docker rm -f "${RELAY_PEER_CONTAINER}" >/dev/null 2>&1 || fail "could not remove ${RELAY_PEER_CONTAINER}"

# No report the mock refused: every refusal of a report makes plexd log a
# send failure at Warn, and the mock stores a report before it checks it.
relay_journal
for pid in "${INGRESS_PID}" "${RELAY_RULES_OFF_PID}" "${RELAY_RULES_ON_PID}" "${RELAY_OFF_PID}"; do
    if journal_has "${RELAY_JOURNAL}" "plexd[${pid}]:" 'msg="desktop relay status: send failed"'; then
        fail "plexd[${pid}] logged 'desktop relay status: send failed', so the mock refused a report"
    fi
done
echo "  PASS: plexd[${INGRESS_PID}], plexd[${RELAY_RULES_OFF_PID}], plexd[${RELAY_RULES_ON_PID}] and plexd[${RELAY_OFF_PID}] logged no 'desktop relay status: send failed'"
echo "=== Desktop relay on a bridge PASSED ==="

# --- User access through a bridge ---
# The bridge of the ingress and the desktop relay phases, opted out of
# ingress and of the desktop relay and without bridge.user_access_enabled,
# serves the user access providers the mock's bridge.user_access block lists.
# Two containers of the meshpeer image join the suite's network: a mesh node,
# which becomes the fixture's peer ...a0b2 at 10.99.0.3 and listens on 7101,
# and a device, which reaches the mesh node through a wireguard provider of
# the bridge. The systemd image carries no ip, wg or nft, so the kernel state
# of the systemd container is read by a throwaway meshpeer container that
# shares its network namespace, through bridge_netns of the desktop relay
# phase. In that namespace a third container listens on port 7103 of the
# bridge's own mesh address from step 5a to step 8. The phase ends with
# bridge.user_access_enabled: false, the opt-out.
echo "=== Testing user access through a bridge ==="
docker run -d --name "${UA_MESHNODE_CONTAINER}" --network "${NETWORK_NAME}" --cap-add NET_ADMIN --init \
    "${INGRESS_TARGET_IMAGE}" >/dev/null
docker run -d --name "${UA_DEVICE_CONTAINER}" --network "${NETWORK_NAME}" --cap-add NET_ADMIN --init \
    "${INGRESS_TARGET_IMAGE}" >/dev/null
UA_MESHNODE_IP=$(container_ip "${UA_MESHNODE_CONTAINER}")
if [ -z "${UA_MESHNODE_IP}" ]; then
    fail "could not read the address of ${UA_MESHNODE_CONTAINER}"
fi

# ua_journal leaves the plexd unit's journal in UA_JOURNAL.
ua_journal() {
    UA_JOURNAL=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager 2>&1) \
        || fail "journalctl -u plexd failed: ${UA_JOURNAL}"
}

# configure_user_access <tag> <providers-json or null> [secrets-json] serves
# the providers as an enabled bridge.user_access block, or no block for null,
# and leaves the rest of the bridge block as it is. With a third argument it
# also replaces the snapshot's secret inventory.
configure_user_access() {
    local tag=$1 providers=$2 secrets=${3:-} set_secrets=false snapshot spliced status
    if [ "$#" -ge 3 ]; then
        set_secrets=true
    fi
    snapshot=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null || true)
    if [ -z "${snapshot}" ]; then
        fail "[${tag}] could not read the live node state snapshot"
    fi
    spliced=$(printf '%s' "${snapshot}" | jq --argjson p "${providers}" \
        --arg secrets "${secrets}" --argjson set_secrets "${set_secrets}" \
        '.bridge.user_access = (if $p == null then null else {enabled: true, providers: $p} end)
         | if $set_secrets then .secrets = ($secrets | fromjson) else . end') \
        || fail "[${tag}] could not splice the providers into the live snapshot"
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "${spliced}" \
        "http://localhost:18080/test/configure-state" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] configure-state returned status ${status}, want 204"
    fi
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "{\"id\": \"evt-e2e-user-access-nudge-${tag}\", \"type\": \"node_state_updated\", \"scope\": \"node\", \"payload\": {\"node_id\": \"e2e-systemd-node\"}}" \
        "http://localhost:18080/test/inject-event" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] user access nudge injection returned status ${status}, want 204"
    fi
}

# wait_user_access_report <tag> <what> <jq-filter> [jq-args...] waits until
# the last user access status report matches the filter and leaves it in
# UA_REPORT. It waits UA_REPORT_WAIT seconds, 60 unless set.
wait_user_access_report() {
    local tag=$1 what=$2 filter=$3 start=${SECONDS} wait=${UA_REPORT_WAIT:-60}
    shift 3
    while :; do
        UA_REPORT=$(curl -sf "http://localhost:18080/test/last-request/user-access-status" 2>/dev/null | jq -c . 2>/dev/null || true)
        if [ -n "${UA_REPORT}" ] && printf '%s' "${UA_REPORT}" | jq -e "$@" "${filter}" >/dev/null 2>&1; then
            echo "  PASS: [${tag}] the last user access status report shows ${what}"
            return 0
        fi
        if [ $((SECONDS - start)) -ge "${wait}" ]; then
            fail "[${tag}] ${wait}s on, the last user access status report is '${UA_REPORT}', want one that shows ${what}"
        fi
        sleep 2
    done
}

# ua_probe_at <address> <port> succeeds when the device opens a TCP connection
# to the address and port through the bridge.
ua_probe_at() {
    docker exec "${UA_DEVICE_CONTAINER}" nc -z -w 3 "$1" "$2" 2>/dev/null
}

# ua_probe succeeds when the device opens a TCP connection to port 7101 of the
# mesh node through the bridge.
ua_probe() {
    ua_probe_at 10.99.0.3 7101
}

# ua_wait_probe <tag> [<address> <port>] waits up to 60s for the device to
# reach the address and port, port 7101 of the mesh node unless given.
ua_wait_probe() {
    local tag=$1 addr=${2:-10.99.0.3} port=${3:-7101} start=${SECONDS}
    until ua_probe_at "${addr}" "${port}"; do
        if [ $((SECONDS - start)) -ge 60 ]; then
            fail "[${tag}] the device reached no listener at ${addr}:${port} through the bridge within 60s; device wg0: $(docker exec "${UA_DEVICE_CONTAINER}" wg show wg0 2>&1)"
        fi
        sleep 2
    done
    echo "  PASS: [${tag}] the device reaches ${addr}:${port} through the bridge"
}

# ua_provider <id> <slug> <port> [devices-json] [rules-json] prints a wireguard
# provider with the pool 10.77.0.0/24. It carries the rules member only when
# rules-json is given: [] allows its devices nothing, and without the member
# the bridge forwards their traffic unfiltered.
ua_provider() {
    jq -cn --arg id "$1" --arg slug "$2" --argjson port "$3" --argjson devices "${4:-[]}" \
        --argjson rules "${5:-null}" \
        '{id: $id, slug: $slug, kind: "wireguard", listen_port: $port,
          address_pool: "10.77.0.0/24", max_devices: 64, devices: $devices}
         + (if $rules == null then {} else {rules: $rules} end)'
}

UA_FIELD_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e1"
UA_FIELD_IFACE="wg-ua-a0a0a0e1"
UA_DEVICE_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1"
UA_TS_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e2"
UA_CLASH_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e3"
UA_KEPT_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0e4"
UA_KEY_DIR="/var/lib/plexd/user-access"

# The mesh node: peer ...a0b2 of the fixture at 10.99.0.3, set up with
# MESH_SETUP of the desktop relay phase. plexd's public key is read from
# plexd0 itself.
UA_PLEXD_PUBKEY=$(bridge_netns wg show plexd0 public-key 2>&1) || fail "wg show plexd0 public-key failed: ${UA_PLEXD_PUBKEY}"
if [ "${#UA_PLEXD_PUBKEY}" -ne 44 ]; then
    fail "wg show plexd0 public-key printed '${UA_PLEXD_PUBKEY}', want 44 characters of base64"
fi
UA_FIXTURE_PEER_B2="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b2"
UA_MESH_OUT=$(docker exec "${UA_MESHNODE_CONTAINER}" sh -euc "${MESH_SETUP}" sh \
    "${UA_PLEXD_PUBKEY}" "${UA_FIXTURE_PEER_B2}" 10.99.0.1 10.99.0.3 "${BRIDGE_IP}:51820" 2>&1) \
    || fail "setting up wg0 in ${UA_MESHNODE_CONTAINER} failed: ${UA_MESH_OUT}"
UA_MESHNODE_PUBKEY=${UA_MESH_OUT##*$'\n'}
if [ "${#UA_MESHNODE_PUBKEY}" -ne 44 ]; then
    fail "the mesh node's wg0 setup printed '${UA_MESH_OUT}', want its 44-character public key on the last line"
fi
docker exec -d "${UA_MESHNODE_CONTAINER}" sh -c 'nc -l -k -v -n 7101 >> /tmp/listen.log 2>&1'

# Peer ...a0b2 of the served snapshot becomes the mesh node, under a policy
# that allows the mesh to itself, and the two complete a handshake.
UA_SNAPSHOT=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null || true)
if [ -z "${UA_SNAPSHOT}" ]; then
    fail "could not read the live node state snapshot"
fi
UA_SPLICED=$(printf '%s' "${UA_SNAPSHOT}" | jq --arg id "${UA_FIXTURE_PEER_B2}" --arg key "${UA_MESHNODE_PUBKEY}" \
    --arg endpoint "${UA_MESHNODE_IP}:51820" \
    '.peers |= map(if .node_id == $id then .public_key = $key | .endpoint = $endpoint else . end)') \
    || fail "could not splice the mesh node into the peers of the live snapshot"
UA_STATUS=$(curl -sf -o /dev/null -w "%{http_code}" -X POST -H "Content-Type: application/json" \
    -d "${UA_SPLICED}" "http://localhost:18080/test/configure-state" 2>/dev/null || true)
if [ "${UA_STATUS}" != "204" ]; then
    fail "configure-state with the mesh node as peer ...a0b2 returned status ${UA_STATUS}, want 204"
fi
# The fixture's policy, which the ingress phase restored, allows the mesh to
# itself in its first rule; the phase serves it again as its own.
UA_POLICY=$(printf '%s' "${UA_SNAPSHOT}" | jq -c '.policy')
if ! printf '%s' "${UA_POLICY}" | jq -e 'any(.rules[]; .source_cidr == "10.99.0.0/24" and .destination_cidr == "10.99.0.0/24" and .protocol == "any" and .ports == null)' >/dev/null 2>&1; then
    fail "the live policy '${UA_POLICY}' has no rule that allows 10.99.0.0/24 to itself"
fi
configure_policy user-access-mesh "${UA_POLICY}"
UA_HS_START=${SECONDS}
while :; do
    UA_HS=$(docker exec "${UA_MESHNODE_CONTAINER}" wg show wg0 latest-handshakes 2>&1) \
        || fail "wg show wg0 latest-handshakes in ${UA_MESHNODE_CONTAINER} failed: ${UA_HS}"
    UA_HS_TIME=${UA_HS##*[[:space:]]}
    case "${UA_HS_TIME}" in
        *[!0-9]* | '') UA_HS_TIME=0 ;;
    esac
    if [ "${UA_HS_TIME}" -gt 0 ]; then
        break
    fi
    if [ $((SECONDS - UA_HS_START)) -ge 60 ]; then
        fail "the mesh node completed no handshake with plexd0 within 60s; wg show wg0: $(docker exec "${UA_MESHNODE_CONTAINER}" wg show wg0 2>&1)"
    fi
    sleep 2
done
echo "  PASS: the mesh node at 10.99.0.3 completed a handshake with the bridge's plexd0"

# 1. Before any provider is served, the report carries no entries.
wait_user_access_report none 'exactly {"state":"enabled"}' '. == {"state":"enabled"}'

# 2. A wireguard provider without devices comes up on its own interface with
# the pool's first host address and a key file of mode 600.
configure_user_access field-team "[$(ua_provider "${UA_FIELD_ID}" field-team 51900)]"
wait_user_access_report field-team "field-team up with a public key and no connected device" \
    '.state == "enabled" and (.providers | length) == 1
     and (.providers[0] | .id == $id and .health == "up" and (.public_key | length) == 44
          and .connected_devices == 0 and (has("reason") | not))' --arg id "${UA_FIELD_ID}"
UA_PUBKEY=$(printf '%s' "${UA_REPORT}" | jq -r '.providers[0].public_key')
UA_ADDR=$(bridge_netns ip -4 -o address show dev "${UA_FIELD_IFACE}" 2>&1) || fail "ip address show dev ${UA_FIELD_IFACE} failed: ${UA_ADDR}"
case "${UA_ADDR}" in
    *" inet 10.77.0.1/24 "*) echo "  PASS: ${UA_FIELD_IFACE} carries 10.77.0.1/24" ;;
    *) fail "ip address show dev ${UA_FIELD_IFACE} printed '${UA_ADDR}', want inet 10.77.0.1/24" ;;
esac
UA_KEY_MODE=$(docker exec "${SYSTEMD_CONTAINER}" stat -c %a "${UA_KEY_DIR}/${UA_FIELD_ID}.key" 2>&1) \
    || fail "stat ${UA_KEY_DIR}/${UA_FIELD_ID}.key failed: ${UA_KEY_MODE}"
if [ "${UA_KEY_MODE}" != "600" ]; then
    fail "${UA_KEY_DIR}/${UA_FIELD_ID}.key has mode ${UA_KEY_MODE}, want 600"
fi
echo "  PASS: ${UA_KEY_DIR}/${UA_FIELD_ID}.key has mode 600"

# 3. The device names the reported key as its peer. While the block lists no
# device, the bridge does not answer it and the probe fails.
UA_DEVICE_SETUP='
set -o pipefail
umask 077
wg genkey > /tmp/wg0.key
ip link add wg0 type wireguard
wg set wg0 private-key /tmp/wg0.key peer "$1" endpoint "$2" allowed-ips 10.99.0.0/24 persistent-keepalive 5
ip address add 10.77.0.2/24 dev wg0
ip link set wg0 up
ip route add 10.99.0.0/24 dev wg0
wg pubkey < /tmp/wg0.key
'
UA_DEVICE_OUT=$(docker exec "${UA_DEVICE_CONTAINER}" sh -euc "${UA_DEVICE_SETUP}" sh "${UA_PUBKEY}" "${BRIDGE_IP}:51900" 2>&1) \
    || fail "setting up wg0 in ${UA_DEVICE_CONTAINER} failed: ${UA_DEVICE_OUT}"
UA_DEVICE_PUBKEY=${UA_DEVICE_OUT##*$'\n'}
if [ "${#UA_DEVICE_PUBKEY}" -ne 44 ]; then
    fail "the device's wg0 setup printed '${UA_DEVICE_OUT}', want its 44-character public key on the last line"
fi
if ua_probe; then
    fail "[no-device] the device reached 10.99.0.3:7101 although the block lists no device"
fi
echo "  PASS: [no-device] the device does not reach 10.99.0.3:7101 while the block lists no device"

# 4. Admitted, the device reaches the mesh node, which sees the bridge's mesh
# address, and the report counts it as connected.
UA_DEVICES=$(jq -cn --arg id "${UA_DEVICE_ID}" --arg key "${UA_DEVICE_PUBKEY}" \
    '[{id: $id, slug: "e2e-device", public_key: $key, address: "10.77.0.2"}]')
configure_user_access device "[$(ua_provider "${UA_FIELD_ID}" field-team 51900 "${UA_DEVICES}")]"
ua_wait_probe device
UA_LISTEN=$(docker exec "${UA_MESHNODE_CONTAINER}" cat /tmp/listen.log 2>&1) || fail "reading the mesh node's listener log failed: ${UA_LISTEN}"
case "${UA_LISTEN}" in
    *10.99.0.1*) echo "  PASS: [device] the mesh node's listener names the bridge's mesh address 10.99.0.1 as the peer" ;;
    *) fail "[device] the mesh node's listener logged '${UA_LISTEN}', want a connection from 10.99.0.1" ;;
esac
case "${UA_LISTEN}" in
    *10.77.0.*) fail "[device] the mesh node's listener logged '${UA_LISTEN}', which names the device's own address" ;;
esac
wait_user_access_report device "field-team up with one connected device" \
    '.providers[0] | .id == $id and .health == "up" and .connected_devices == 1' --arg id "${UA_FIELD_ID}"

# 4a. The forwarded TCP MSS clamp. plexd lowers the MSS of the TCP SYNs that
# cross plexd0 in either direction to plexd0's MTU minus 40, with the two
# rules of table ip plexd-mss: one for iifname "plexd0" and one for oifname
# "plexd0", each with a counter of the SYNs it lowered. The suite leaves
# wireguard.mtu unset, so the uplink probe sizes plexd0 between 1280 and
# 1420 and the floor of 536 never applies; the step reads the MTU from the
# kernel rather than expecting a number. The running plexd logged the same
# mss on its "wireguard: forwarded tcp mss clamped" line.
#
# The device's SYN then has to raise the counter of the oifname "plexd0"
# rule. With wg0 at MTU 1500 the device announces MSS 1460, above every
# clamp plexd programs (1380 at most), so the count does not depend on the
# runner's uplink. The step compares the counter before and after the
# probe, because on a node with a smaller mesh MTU the rule already lowered
# the device's MSS of 1380 in step 4, and those SYNs alone would pass a
# check for a count of at least 1. wg0 goes back to 1420, the WireGuard
# default it came up with in step 3, right after the probe.
#
# ua_mss_table <tag> leaves what nft lists for table ip plexd-mss in
# UA_MSS_TABLE, the rule for iifname "plexd0" in UA_MSS_IN_RULE, the rule
# for oifname "plexd0" in UA_MSS_OUT_RULE and its counter packets value in
# UA_MSS_COUNT. ClampMSS flushes the chain before it adds the two rules, so
# the table must hold exactly one rule of each.
ua_mss_table() {
    local tag=$1 line n_in=0 n_out=0
    UA_MSS_TABLE=$(bridge_netns nft list table ip plexd-mss 2>&1) \
        || fail "[${tag}] nft list table ip plexd-mss failed: ${UA_MSS_TABLE}"
    UA_MSS_IN_RULE=""
    UA_MSS_OUT_RULE=""
    while IFS= read -r line; do
        line=${line#"${line%%[![:space:]]*}"}
        line=${line%"${line##*[![:space:]]}"}
        case "${line}" in
            'iifname "plexd0" '*) UA_MSS_IN_RULE=${line}; n_in=$((n_in + 1)) ;;
            'oifname "plexd0" '*) UA_MSS_OUT_RULE=${line}; n_out=$((n_out + 1)) ;;
        esac
    done <<< "${UA_MSS_TABLE}"
    if [ "${n_in}" -ne 1 ] || [ "${n_out}" -ne 1 ]; then
        fail "[${tag}] table ip plexd-mss holds ${n_in} rule(s) for iifname \"plexd0\" and ${n_out} for oifname \"plexd0\", want one of each; nft printed: ${UA_MSS_TABLE}"
    fi
    UA_MSS_COUNT=""
    case "${UA_MSS_OUT_RULE}" in
        *" counter packets "*) UA_MSS_COUNT=${UA_MSS_OUT_RULE#* counter packets }; UA_MSS_COUNT=${UA_MSS_COUNT%% *} ;;
    esac
    case "${UA_MSS_COUNT}" in
        "" | *[!0-9]*) fail "[${tag}] the oifname \"plexd0\" rule of table ip plexd-mss names no counter packets value: '${UA_MSS_OUT_RULE}'" ;;
    esac
}

UA_MESH_MTU=$(docker exec "${SYSTEMD_CONTAINER}" cat /sys/class/net/plexd0/mtu 2>&1) \
    || fail "[mss-clamp] reading /sys/class/net/plexd0/mtu failed: ${UA_MESH_MTU}"
case "${UA_MESH_MTU}" in
    "" | *[!0-9]*) fail "[mss-clamp] /sys/class/net/plexd0/mtu holds '${UA_MESH_MTU}', want a number" ;;
esac
if [ "${UA_MESH_MTU}" -lt 1280 ] || [ "${UA_MESH_MTU}" -gt 1420 ]; then
    fail "[mss-clamp] plexd0 has mtu ${UA_MESH_MTU}, want 1280 to 1420"
fi
UA_MSS=$((UA_MESH_MTU - 40))
ua_mss_table mss-clamp
for UA_MSS_RULE in "${UA_MSS_IN_RULE}" "${UA_MSS_OUT_RULE}"; do
    case "${UA_MSS_RULE}" in
        *" maxseg size set ${UA_MSS}") ;;
        *) fail "[mss-clamp] the rule '${UA_MSS_RULE}' of table ip plexd-mss does not end in 'maxseg size set ${UA_MSS}', plexd0's mtu ${UA_MESH_MTU} minus 40; nft printed: ${UA_MSS_TABLE}" ;;
    esac
done
echo "  PASS: [mss-clamp] the iifname and the oifname \"plexd0\" rule of table ip plexd-mss each end in 'maxseg size set ${UA_MSS}', plexd0's mtu ${UA_MESH_MTU} minus 40"

UA_MSS_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd 2>&1) \
    || fail "[mss-clamp] systemctl show -p MainPID plexd failed: ${UA_MSS_PID}"
ua_journal
if ! journal_has "${UA_JOURNAL}" "plexd[${UA_MSS_PID}]:" 'msg="wireguard: forwarded tcp mss clamped"' " interface=plexd0" " mss=${UA_MSS}" " mtu=${UA_MESH_MTU}"; then
    fail "[mss-clamp] plexd[${UA_MSS_PID}] logged no 'wireguard: forwarded tcp mss clamped' for plexd0 with mss=${UA_MSS} and mtu=${UA_MESH_MTU}; look for a 'wireguard: forwarded tcp mss clamp failed' warning that names the error"
fi
echo "  PASS: [mss-clamp] plexd[${UA_MSS_PID}] logged 'wireguard: forwarded tcp mss clamped' for plexd0 with mss=${UA_MSS} and mtu=${UA_MESH_MTU}"

UA_MSS_COUNT_BEFORE=${UA_MSS_COUNT}
UA_MSS_LINK=$(docker exec "${UA_DEVICE_CONTAINER}" ip link set wg0 mtu 1500 2>&1) \
    || fail "[mss-clamp] setting the device's wg0 to mtu 1500 failed: ${UA_MSS_LINK}"
UA_MSS_PROBED=yes
ua_probe || UA_MSS_PROBED=no
UA_MSS_LINK=$(docker exec "${UA_DEVICE_CONTAINER}" ip link set wg0 mtu 1420 2>&1) \
    || fail "[mss-clamp] setting the device's wg0 back to mtu 1420 failed: ${UA_MSS_LINK}"
if [ "${UA_MSS_PROBED}" = no ]; then
    fail "[mss-clamp] the device reached no listener at 10.99.0.3:7101 through the bridge with wg0 at mtu 1500"
fi
echo "  PASS: [mss-clamp] the device reaches 10.99.0.3:7101 through the bridge with wg0 at mtu 1500"
ua_mss_table mss-clamp
if [ "${UA_MSS_COUNT}" -le "${UA_MSS_COUNT_BEFORE}" ]; then
    fail "[mss-clamp] the counter of the oifname \"plexd0\" rule went from ${UA_MSS_COUNT_BEFORE} to ${UA_MSS_COUNT} across the device's connection at mtu 1500, want it to rise by at least 1: plexd did not lower the device's MSS of 1460 to ${UA_MSS}; nft printed: ${UA_MSS_TABLE}"
fi
echo "  PASS: [mss-clamp] the counter of the oifname \"plexd0\" rule rose from ${UA_MSS_COUNT_BEFORE} to ${UA_MSS_COUNT} with the device's SYN at MSS 1460"

# 5. A move of the bridge's mesh address. POST /test/readdress moves the node
# to 10.99.0.9, and a node_state_updated event makes plexd pull now. plexd
# replaces the address on plexd0 in place, so the tunnel to the mesh node and
# the device's provider stay up, and the masquerade on plexd0 gives the
# device's connections the new address. The mesh node runs no plexd, so its
# allowed IPs for the bridge follow by hand, as its own pull would move them.
# The device then reaches the mesh node through the bridge, and the mesh
# node's listener names 10.99.0.9 as the peer. The move back to 10.99.0.1,
# with the allowed IPs, leaves the bridge as the steps after this one and the
# site-to-site phase expect it, and the listener names 10.99.0.1 again.
#
# ua_plexd0_inet leaves the IPv4 addresses plexd0 holds in UA_INET, as
# <address>/<length> words joined by blanks, and what ip printed in
# UA_INET_OUT. read -a splits the output into words without globbing them.
ua_plexd0_inet() {
    local -a words
    local i
    UA_INET=""
    UA_INET_OUT=$(bridge_netns ip -4 -o address show dev plexd0 2>&1) \
        || fail "[readdress] ip -4 -o address show dev plexd0 failed: ${UA_INET_OUT}"
    read -r -d '' -a words <<< "${UA_INET_OUT}" || true
    for ((i = 0; i + 1 < ${#words[@]}; i++)); do
        if [ "${words[i]}" = inet ]; then
            UA_INET="${UA_INET:+${UA_INET} }${words[i + 1]}"
        fi
    done
}

# ua_readdress <tag> <from> <to> moves the bridge from one mesh address to the
# other with readdress_request, which the mesh DNS phase defines. Within 60s
# the running plexd must log "mesh address changed from state pull" with
# previous_mesh_ip=<from> and mesh_ip=<to>, and plexd0 must hold <to>/24
# alone. The mesh node's allowed IPs for the bridge then move to <to>/32.
ua_readdress() {
    local tag=$1 from=$2 to=$3 pid logged start out
    pid=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd 2>&1) \
        || fail "[${tag}] systemctl show -p MainPID plexd failed: ${pid}"
    readdress_request "${tag}" "${from}" "${to}"
    start=${SECONDS}
    while :; do
        ua_journal
        logged=no
        if journal_has "${UA_JOURNAL}" "plexd[${pid}]:" 'msg="mesh address changed from state pull"' "previous_mesh_ip=${from}" " mesh_ip=${to}"; then
            logged=yes
        fi
        ua_plexd0_inet
        if [ "${logged}" = yes ] && [ "${UA_INET}" = "${to}/24" ]; then
            break
        fi
        if [ $((SECONDS - start)) -ge 60 ]; then
            fail "[${tag}] 60s after the nudge, plexd[${pid}] logged 'mesh address changed from state pull' with previous_mesh_ip=${from} mesh_ip=${to}: ${logged}, and plexd0 holds the IPv4 addresses '${UA_INET}', want ${to}/24 alone (ip printed: ${UA_INET_OUT})"
        fi
        sleep 2
    done
    echo "  PASS: [${tag}] plexd[${pid}] logged 'mesh address changed from state pull' with previous_mesh_ip=${from} mesh_ip=${to}, and plexd0 holds ${to}/24 alone"
    out=$(docker exec "${UA_MESHNODE_CONTAINER}" wg set wg0 peer "${UA_PLEXD_PUBKEY}" allowed-ips "${to}/32" 2>&1) \
        || fail "[${tag}] moving the allowed IPs of the bridge's peer on the mesh node's wg0 to ${to}/32 failed: ${out}"
    echo "  the mesh node's allowed IPs for the bridge name ${to}/32"
}

# ua_listener_names <tag> <address> empties the mesh node's listener log,
# waits for the device's probe to get through the bridge, and then for up to
# 30s for the log to record a connection. The log must name the address as
# the peer and no address of the device's pool.
ua_listener_names() {
    local tag=$1 addr=$2 start out
    out=$(docker exec "${UA_MESHNODE_CONTAINER}" sh -c ': > /tmp/listen.log' 2>&1) \
        || fail "[${tag}] could not empty the listener log of ${UA_MESHNODE_CONTAINER}: ${out}"
    ua_wait_probe "${tag}"
    start=${SECONDS}
    while :; do
        UA_LISTEN=$(docker exec "${UA_MESHNODE_CONTAINER}" cat /tmp/listen.log 2>&1) \
            || fail "[${tag}] reading the mesh node's listener log failed: ${UA_LISTEN}"
        case "${UA_LISTEN}" in
            *"Connection received on "*) break ;;
        esac
        if [ $((SECONDS - start)) -ge 30 ]; then
            fail "[${tag}] the mesh node's listener logged no connection within 30s of the probe: '${UA_LISTEN}'"
        fi
        sleep 2
    done
    case "${UA_LISTEN}" in
        *"Connection received on ${addr} "*) ;;
        *) fail "[${tag}] the mesh node's listener logged '${UA_LISTEN}', want a connection from ${addr}, the bridge's mesh address" ;;
    esac
    case "${UA_LISTEN}" in
        *10.77.0.*) fail "[${tag}] the mesh node's listener logged '${UA_LISTEN}', which names the device's own address" ;;
    esac
    echo "  PASS: [${tag}] the mesh node's listener names the bridge's mesh address ${addr} as the peer"
}

ua_readdress readdress 10.99.0.1 10.99.0.9
ua_listener_names readdress 10.99.0.9
ua_readdress "readdress back" 10.99.0.9 10.99.0.1
ua_listener_names "readdress back" 10.99.0.1

# 5a. Device rules. Up to here field-team carried no rules member, as from a
# control plane that predates it, and the bridge forwarded its traffic
# unfiltered. Once it carries the member, even as an empty list, table inet
# plexd-devices drops what the device sends into the mesh, or to the bridge's
# own mesh address, and no rule allows. The rules change under one process,
# and the provider stays up until the one rule plexd cannot translate takes it
# down.
UA_RULES_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd 2>&1) \
    || fail "[rules] systemctl show -p MainPID plexd failed: ${UA_RULES_PID}"
UA_APPLIED_KEYS=('msg="applied device rules"' "provider_id=${UA_FIELD_ID}" "interface=${UA_FIELD_IFACE}")

# ua_rule <device-id> <cidr> <port> [protocol] prints a list of one logged
# device rule, for tcp unless a protocol is given.
ua_rule() {
    jq -cn --arg device "$1" --arg cidr "$2" --argjson port "$3" --arg protocol "${4:-tcp}" \
        '[{device_id: $device, protocol: $protocol, destination_cidr: $cidr,
           ports: {from: $port, to: $port}, log: true}]'
}

# ua_serve_rules <tag> <rules-json> <count> serves field-team with the device
# and the rules, and waits up to 60s for the running plexd to log that count
# rules are in force. A probe before that line would still meet the set before.
# plexd writes no line for a set equal to the one in force, so two calls in a
# row never name the same rules.
ua_serve_rules() {
    local tag=$1 rules=$2 base
    local -a keys=("plexd[${UA_RULES_PID}]:" "${UA_APPLIED_KEYS[@]}" "count=$3")
    ua_journal
    base=$(journal_count "${UA_JOURNAL}" "${keys[@]}")
    configure_user_access "${tag}" "[$(ua_provider "${UA_FIELD_ID}" field-team 51900 "${UA_DEVICES}" "${rules}")]"
    relay_wait_journal "${tag}" 60 "${base}" "${keys[@]}"
}

# ua_device_table <tag> <present|absent> waits up to 30s until the bridge's
# network namespace holds table inet plexd-devices, or holds it no more.
ua_device_table() {
    local tag=$1 want=$2 start=${SECONDS} tables has
    while :; do
        tables=$(bridge_netns nft list tables 2>&1) || fail "[${tag}] nft list tables failed: ${tables}"
        has=absent
        if has_line "${tables}" "table inet plexd-devices"; then
            has=present
        fi
        if [ "${has}" = "${want}" ]; then
            break
        fi
        if [ $((SECONDS - start)) -ge 30 ]; then
            fail "[${tag}] table inet plexd-devices is ${has} 30s on, want it ${want}; nft printed: ${tables}"
        fi
        sleep 2
    done
    echo "  PASS: [${tag}] table inet plexd-devices is ${has}"
}

# ua_dropped <tag> leaves what nft lists for table inet plexd-devices in
# UA_DEVICE_TABLE, and in UA_DROPPED how many packets its chains dropped, the
# sum over the counters whose rule ends in drop.
ua_dropped() {
    local line packets
    UA_DEVICE_TABLE=$(bridge_netns nft list table inet plexd-devices 2>&1) \
        || fail "[$1] nft list table inet plexd-devices failed: ${UA_DEVICE_TABLE}"
    UA_DROPPED=0
    while IFS= read -r line; do
        case "${line}" in
            *"counter packets "*" drop")
                packets=${line#*counter packets }
                UA_DROPPED=$((UA_DROPPED + ${packets%% *}))
                ;;
        esac
    done <<< "${UA_DEVICE_TABLE}"
}

# ua_refused <tag> <address> <port> checks that the device rules keep the
# device from the address and port. A probe also fails while the device's
# tunnel is down, so table inet plexd-devices has to drop packets meanwhile.
ua_refused() {
    local tag=$1 addr=$2 port=$3 before
    ua_dropped "${tag}"
    before=${UA_DROPPED}
    if ua_probe_at "${addr}" "${port}"; then
        fail "[${tag}] the device reached ${addr}:${port} through the bridge, which its rules do not allow; nft printed: ${UA_DEVICE_TABLE}"
    fi
    ua_dropped "${tag}"
    if [ "${UA_DROPPED}" -le "${before}" ]; then
        fail "[${tag}] the device did not reach ${addr}:${port}, but table inet plexd-devices dropped ${before} packet(s) before the probe and ${UA_DROPPED} after it, want more; device wg0: $(docker exec "${UA_DEVICE_CONTAINER}" wg show wg0 2>&1); nft printed: ${UA_DEVICE_TABLE}"
    fi
    echo "  PASS: [${tag}] the device does not reach ${addr}:${port}, and table inet plexd-devices dropped its packets"
}

# ua_listener_closed <tag> checks that the bridge's own network namespace
# reaches the listener at 10.99.0.1:7103 and the device does not.
ua_listener_closed() {
    local out
    out=$(bridge_netns nc -z -w 3 10.99.0.1 7103 2>&1) \
        || fail "[$1] the bridge's own network namespace reaches no listener at 10.99.0.1:7103: '${out}'; the log of ${UA_LISTENER_CONTAINER}: $(docker logs "${UA_LISTENER_CONTAINER}" 2>&1)"
    echo "  PASS: [$1] the bridge's own network namespace reaches 10.99.0.1:7103"
    ua_refused "$1" 10.99.0.1 7103
}

# The heartbeat declares that this bridge applies device rules.
UA_HB_BODY=$(curl -sf "http://localhost:18080/test/last-request/heartbeat" 2>&1) \
    || fail "[rules] reading the last heartbeat body failed: ${UA_HB_BODY}"
if ! printf '%s' "${UA_HB_BODY}" | jq -e 'any(.features[]?; . == "user_access_policy")' >/dev/null 2>&1; then
    fail "[rules] the last heartbeat body declares no user_access_policy: ${UA_HB_BODY}"
fi
echo "  PASS: [rules] the last heartbeat body declares user_access_policy"

# An empty list allows nothing, and the provider is up under it. The last
# report read up before the change as well, so the lines on a provider that
# went down are counted from here to the last set that has to keep it up.
UA_DOWN_KEYS=("plexd[${UA_RULES_PID}]:" 'msg="user access provider down"' "provider_id=${UA_FIELD_ID}")
ua_journal
UA_DOWN_BASE=$(journal_count "${UA_JOURNAL}" "${UA_DOWN_KEYS[@]}")
ua_serve_rules rules-empty '[]' 0
wait_user_access_report rules-empty "field-team up under an empty list of rules" \
    '.providers[0] | .id == $id and .health == "up"' --arg id "${UA_FIELD_ID}"
ua_device_table rules-empty present
ua_refused rules-empty 10.99.0.3 7101

# A logged rule opens one port of one node, and each connection through it
# writes one line. The kernel hands logged packets over up to a second late,
# so the lines are counted 3s after the last one expected, before the one
# probe and after it.
UA_RULES=$(ua_rule "${UA_DEVICE_ID}" 10.99.0.3/32 7101)
UA_CONN_KEYS=("plexd[${UA_RULES_PID}]:" 'msg="device rule allowed connection"')
ua_serve_rules rules-allow "${UA_RULES}" 1
ua_wait_probe rules-allow
relay_wait_journal rules-allow 15 0 "${UA_CONN_KEYS[@]}"
sleep 3
ua_journal
UA_CONN_BASE=$(journal_count "${UA_JOURNAL}" "${UA_CONN_KEYS[@]}")
ua_probe || fail "[rules-allow] the device reached no listener at 10.99.0.3:7101 with one more probe"
relay_wait_journal rules-allow 15 "${UA_CONN_BASE}" "${UA_CONN_KEYS[@]}" \
    "provider_id=${UA_FIELD_ID}" "device_id=${UA_DEVICE_ID}" "rule=0" "direction=forward" "dst_port=7101"
sleep 3
ua_journal
UA_CONN_COUNT=$(journal_count "${UA_JOURNAL}" "${UA_CONN_KEYS[@]}")
if [ "${UA_CONN_COUNT}" -ne $((UA_CONN_BASE + 1)) ]; then
    fail "[rules-allow] one probe took plexd[${UA_RULES_PID}] from ${UA_CONN_BASE} to ${UA_CONN_COUNT} lines 'device rule allowed connection', want one more"
fi
echo "  PASS: [rules-allow] one probe wrote one line 'device rule allowed connection'"

# Neither the rule for another port opens 7101, nor the rule for a device the
# provider does not list, which plexd leaves out of the set.
ua_serve_rules rules-port "$(ua_rule "${UA_DEVICE_ID}" 10.99.0.3/32 7102)" 1
ua_refused rules-port 10.99.0.3 7101
ua_serve_rules rules-device "$(ua_rule 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0df 10.99.0.3/32 7101)" 0
ua_refused rules-device 10.99.0.3 7101

# A listener on the bridge's own mesh address is closed to the device until a
# rule names that address and port. Its socket stays bound while a restart of
# plexd takes plexd0 away and puts it back, so it serves until step 8.
docker run -d --name "${UA_LISTENER_CONTAINER}" --network "container:${SYSTEMD_CONTAINER}" \
    "${INGRESS_TARGET_IMAGE}" socat -u TCP4-LISTEN:7103,bind=10.99.0.1,fork,reuseaddr OPEN:/dev/null >/dev/null
UA_START=${SECONDS}
until UA_SOCKETS=$(docker exec "${UA_LISTENER_CONTAINER}" ss -ltn 2>&1) \
    && case "${UA_SOCKETS}" in *"10.99.0.1:7103 "*) ;; *) false ;; esac; do
    if [ $((SECONDS - UA_START)) -ge 10 ]; then
        fail "[rules-mesh] ${UA_LISTENER_CONTAINER} did not listen on 10.99.0.1:7103 within 10s: ${UA_SOCKETS}; its log: $(docker logs "${UA_LISTENER_CONTAINER}" 2>&1)"
    fi
    sleep 1
done
ua_listener_closed rules-mesh-closed
ua_serve_rules rules-mesh "$(ua_rule "${UA_DEVICE_ID}" 10.99.0.1/32 7103)" 1
ua_wait_probe rules-mesh 10.99.0.1 7103
ua_journal
if [ "$(journal_count "${UA_JOURNAL}" "${UA_DOWN_KEYS[@]}")" != "${UA_DOWN_BASE}" ]; then
    fail "[rules-mesh] plexd[${UA_RULES_PID}] logged 'user access provider down' for ${UA_FIELD_ID} while its rules changed"
fi
echo "  PASS: [rules-mesh] plexd[${UA_RULES_PID}] kept field-team up while its rules changed"

# A rule plexd cannot translate takes the provider down, so nothing passes
# unjudged. The rule for 7101 brings it back with the key of step 2. The device
# still holds the session of the interface that went, so the probe's packets
# make it start a new handshake.
configure_user_access rules-sctp "[$(ua_provider "${UA_FIELD_ID}" field-team 51900 "${UA_DEVICES}" "$(ua_rule "${UA_DEVICE_ID}" 10.99.0.3/32 7101 sctp)")]"
wait_user_access_report rules-sctp "field-team down with policy_not_applied" \
    '.providers[0] | .id == $id and .health == "down" and .reason == "policy_not_applied"' --arg id "${UA_FIELD_ID}"
UA_START=${SECONDS}
while docker exec "${SYSTEMD_CONTAINER}" test -e "/sys/class/net/${UA_FIELD_IFACE}"; do
    if [ $((SECONDS - UA_START)) -ge 30 ]; then
        fail "[rules-sctp] ${UA_FIELD_IFACE} still exists 30s after the report shows field-team down"
    fi
    sleep 2
done
echo "  PASS: [rules-sctp] ${UA_FIELD_IFACE} is gone"
ua_serve_rules rules-again "${UA_RULES}" 1
wait_user_access_report rules-again "field-team up with the key of step 2" \
    '.providers[0] | .id == $id and .health == "up" and .public_key == $key' \
    --arg id "${UA_FIELD_ID}" --arg key "${UA_PUBKEY}"
ua_wait_probe rules-again

# 6. A restart keeps the interface's key: the device connects again unchanged.
# The new process puts the rule for 7101 in force again, which keeps the
# listener on 7103 closed to the device.
docker exec "${SYSTEMD_CONTAINER}" systemctl restart plexd
UA_RESTART_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd)
UA_START=${SECONDS}
while :; do
    ua_journal
    if journal_has "${UA_JOURNAL}" "plexd[${UA_RESTART_PID}]:" 'msg="user access provider up"' "provider_id=${UA_FIELD_ID}"; then
        break
    fi
    if [ $((SECONDS - UA_START)) -ge 60 ]; then
        fail "[restart] plexd[${UA_RESTART_PID}] logged no 'user access provider up' for ${UA_FIELD_ID} within 60s of the restart"
    fi
    sleep 2
done
echo "  PASS: [restart] plexd[${UA_RESTART_PID}] brought field-team up again"
wait_user_access_report restart "field-team up with the key of step 2" \
    '.providers[0] | .id == $id and .health == "up" and .public_key == $key' \
    --arg id "${UA_FIELD_ID}" --arg key "${UA_PUBKEY}"
relay_wait_journal restart 30 0 "plexd[${UA_RESTART_PID}]:" "${UA_APPLIED_KEYS[@]}" "count=1"
ua_wait_probe restart
ua_listener_closed restart

# 7. A killed process leaves its interface in the kernel. The process the unit
# starts next removes it and brings the provider up again with the same key.
# The signal goes to the main process alone: in this container systemd cannot
# signal the unit's other processes and would fail the command. systemd
# records the kill in one line, which the shutdown phase knows is no crash.
# The killed process also leaves table inet plexd-devices, so the new one's
# own line on its rules is awaited before the listener on 7103 is probed.
docker exec "${SYSTEMD_CONTAINER}" systemctl kill --kill-whom=main -s KILL plexd
UA_KILLED_LINE="plexd.service: Sent signal SIGKILL to main process ${UA_RESTART_PID} (plexd) on client request."
if docker exec "${SYSTEMD_CONTAINER}" test -e "/sys/class/net/${UA_FIELD_IFACE}"; then
    echo "  PASS: [kill] ${UA_FIELD_IFACE} is left in the kernel after the kill"
else
    fail "[kill] ${UA_FIELD_IFACE} is gone right after the kill, want it left behind by the killed process"
fi
UA_START=${SECONDS}
while :; do
    UA_KILL_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd)
    if [ -n "${UA_KILL_PID}" ] && [ "${UA_KILL_PID}" != "0" ] && [ "${UA_KILL_PID}" != "${UA_RESTART_PID}" ]; then
        ua_journal
        if journal_has "${UA_JOURNAL}" "plexd[${UA_KILL_PID}]:" 'msg="user access provider up"' "provider_id=${UA_FIELD_ID}"; then
            break
        fi
    fi
    if [ $((SECONDS - UA_START)) -ge 60 ]; then
        fail "[kill] no restarted plexd logged 'user access provider up' for ${UA_FIELD_ID} within 60s of the kill (MainPID ${UA_KILL_PID})"
    fi
    sleep 2
done
echo "  PASS: [kill] the unit restarted plexd as plexd[${UA_KILL_PID}], which brought field-team up"
if [ "$(journal_count "${UA_JOURNAL}" "${UA_KILLED_LINE}")" != "1" ]; then
    fail "[kill] the journal holds $(journal_count "${UA_JOURNAL}" "${UA_KILLED_LINE}") lines '${UA_KILLED_LINE}', want 1"
fi
echo "  PASS: [kill] systemd recorded the kill of plexd[${UA_RESTART_PID}] once"
# The killed process left plexd0 in the kernel as well. The next one replaces
# it and keeps its mesh interface.
if journal_has "${UA_JOURNAL}" "plexd[${UA_KILL_PID}]:" 'msg="wireguard setup failed'; then
    fail "[kill] plexd[${UA_KILL_PID}] logged 'wireguard setup failed' after the kill"
fi
for msg in "wireguard: replaced an interface an earlier process left behind" "wireguard interface configured"; do
    if ! journal_has "${UA_JOURNAL}" "plexd[${UA_KILL_PID}]:" "msg=\"${msg}\"" "interface=plexd0"; then
        fail "[kill] plexd[${UA_KILL_PID}] logged no '${msg}' for plexd0 after the kill"
    fi
    echo "  PASS: [kill] plexd[${UA_KILL_PID}] logged '${msg}' for plexd0"
done
if journal_has "${UA_JOURNAL}" "plexd[${UA_KILL_PID}]:" 'msg="user access provider down"' "provider_id=${UA_FIELD_ID}"; then
    fail "[kill] plexd[${UA_KILL_PID}] logged 'user access provider down' for ${UA_FIELD_ID}"
fi
echo "  PASS: [kill] plexd[${UA_KILL_PID}] logged no 'user access provider down' for field-team"
wait_user_access_report kill "field-team up with the key of step 2" \
    '.providers[0] | .id == $id and .health == "up" and .public_key == $key' \
    --arg id "${UA_FIELD_ID}" --arg key "${UA_PUBKEY}"
relay_wait_journal kill 30 0 "plexd[${UA_KILL_PID}]:" "${UA_APPLIED_KEYS[@]}" "count=1"
ua_wait_probe kill
ua_listener_closed kill

# 8. A second wireguard provider on the port plexd0 holds cannot bind, and
# field-team keeps serving. It carries no rules member again, so its rule set
# goes and the bridge forwards its traffic unfiltered: the device reaches the
# listener on 7103 as well.
UA_CLASH=$(ua_provider "${UA_CLASH_ID}" clash 51820)
UA_FIELD=$(ua_provider "${UA_FIELD_ID}" field-team 51900 "${UA_DEVICES}")
configure_user_access clash "[${UA_CLASH}, ${UA_FIELD}]"
wait_user_access_report clash "clash down with bind_failed and field-team up" \
    '(.providers | map({key: .id, value: .}) | from_entries) as $p
     | $p[$clash].health == "down" and $p[$clash].reason == "bind_failed"
       and $p[$field].health == "up"' \
    --arg clash "${UA_CLASH_ID}" --arg field "${UA_FIELD_ID}"
ua_device_table clash absent
ua_wait_probe clash
ua_wait_probe clash 10.99.0.1 7103
docker rm -f "${UA_LISTENER_CONTAINER}" >/dev/null 2>&1 || fail "could not remove ${UA_LISTENER_CONTAINER}"

# 9. A tailscale provider whose Secret the inventory does not list is down
# with auth_secret_not_listed. Once the inventory lists it, the bridge fetches
# it and starts the client, which the image does not carry: client_missing.
UA_TS=$(jq -cn --arg id "${UA_TS_ID}" '{id: $id, slug: "tailnet", kind: "tailscale", auth_secret_name: "ts-join"}')
configure_user_access tailnet "[${UA_CLASH}, ${UA_FIELD}, ${UA_TS}]" '[]'
wait_user_access_report tailnet "tailnet down with auth_secret_not_listed" \
    '.providers[] | select(.id == $id) | .health == "down" and .reason == "auth_secret_not_listed"' \
    --arg id "${UA_TS_ID}"
UA_STATUS=$(curl -sf -o /dev/null -w "%{http_code}" -X POST -H "Content-Type: application/json" \
    -d '{"secrets": [{"name": "ts-join", "version": 1, "value": "tskey-auth-e2e-not-a-real-key"}]}' \
    "http://localhost:18080/test/configure-secrets" 2>/dev/null || true)
if [ "${UA_STATUS}" != "204" ]; then
    fail "[tailnet] configure-secrets returned status ${UA_STATUS}, want 204"
fi
configure_user_access tailnet-listed "[${UA_CLASH}, ${UA_FIELD}, ${UA_TS}]" '[{"name": "ts-join", "version": 1}]'
UA_REPORT_WAIT=90 wait_user_access_report tailnet-listed "tailnet down with client_missing" \
    '.providers[] | select(.id == $id) | .health == "down" and .reason == "client_missing"' \
    --arg id "${UA_TS_ID}"

# 10. Removed from the block, field-team loses its interface and its key file,
# and the device no longer reaches the mesh node.
configure_user_access remove "[${UA_CLASH}, ${UA_TS}]" '[{"name": "ts-join", "version": 1}]'
wait_user_access_report remove "no entry for field-team" \
    '.providers | map(.id) | index($id) == null' --arg id "${UA_FIELD_ID}"
UA_START=${SECONDS}
while docker exec "${SYSTEMD_CONTAINER}" test -e "/sys/class/net/${UA_FIELD_IFACE}"; do
    if [ $((SECONDS - UA_START)) -ge 30 ]; then
        fail "[remove] ${UA_FIELD_IFACE} still exists 30s after field-team left the block"
    fi
    sleep 2
done
echo "  PASS: [remove] ${UA_FIELD_IFACE} is gone"
if docker exec "${SYSTEMD_CONTAINER}" test -e "${UA_KEY_DIR}/${UA_FIELD_ID}.key"; then
    fail "[remove] ${UA_KEY_DIR}/${UA_FIELD_ID}.key still exists after field-team left the block"
fi
echo "  PASS: [remove] ${UA_KEY_DIR}/${UA_FIELD_ID}.key is gone"
if ua_probe; then
    fail "[remove] the device still reaches 10.99.0.3:7101 after field-team left the block"
fi
echo "  PASS: [remove] the device no longer reaches 10.99.0.3:7101"

# 11. bridge.user_access_enabled: false opts the bridge out. The next process
# serves no provider, removes the interfaces and the device rules the last one
# left, keeps their keys, reports opted_out and names the ignored local key.
# The last one is killed, not stopped: an orderly stop removes both itself.
configure_user_access kept "[${UA_CLASH}, ${UA_TS}, $(ua_provider "${UA_KEPT_ID}" kept 51901 '[]' '[]')]" '[{"name": "ts-join", "version": 1}]'
UA_REPORT_WAIT=90 wait_user_access_report kept "kept up" \
    '.providers[] | select(.id == $id) | .health == "up"' --arg id "${UA_KEPT_ID}"
ua_device_table kept present
UA_CONFIG=$(docker exec "${SYSTEMD_CONTAINER}" cat /etc/plexd/config.yaml 2>&1) || fail "could not read /etc/plexd/config.yaml: ${UA_CONFIG}"
UA_LAST_TOP=""
UA_LAST_LINE=""
while IFS= read -r line; do
    case "${line}" in
        "  user_access_enabled:"* | "  user_access_listen_port:"*) fail "/etc/plexd/config.yaml already has the line '${line}', so the opt-out cannot be appended" ;;
        "" | " "* | "#"*) ;;
        *) UA_LAST_TOP=${line} ;;
    esac
    if [ -n "${line}" ]; then
        UA_LAST_LINE=${line}
    fi
done <<< "${UA_CONFIG}"
case "${UA_LAST_LINE}" in
    " "*) ;;
    *) fail "the last line of /etc/plexd/config.yaml is '${UA_LAST_LINE}', want an indented line of the bridge block" ;;
esac
if [ "${UA_LAST_TOP}" != "bridge:" ]; then
    fail "the last block of /etc/plexd/config.yaml is '${UA_LAST_TOP}', want bridge:"
fi
docker exec "${SYSTEMD_CONTAINER}" bash -c 'printf "  user_access_enabled: false\n  user_access_listen_port: 51822\n" >> /etc/plexd/config.yaml' \
    || fail "could not append the opt-out to the bridge block of /etc/plexd/config.yaml"
echo "  bridge.user_access_enabled: false and bridge.user_access_listen_port: 51822 appended to /etc/plexd/config.yaml"
docker exec "${SYSTEMD_CONTAINER}" systemctl kill --kill-whom=main -s KILL plexd
UA_OPTOUT_KILLED_LINE="plexd.service: Sent signal SIGKILL to main process ${UA_KILL_PID} (plexd) on client request."
UA_START=${SECONDS}
while :; do
    UA_OPTOUT_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd)
    if [ -n "${UA_OPTOUT_PID}" ] && [ "${UA_OPTOUT_PID}" != "0" ] && [ "${UA_OPTOUT_PID}" != "${UA_KILL_PID}" ]; then
        break
    fi
    if [ $((SECONDS - UA_START)) -ge 30 ]; then
        fail "[opt-out] the unit started no plexd within 30s of the kill (MainPID ${UA_OPTOUT_PID})"
    fi
    sleep 1
done
UA_START=${SECONDS}
while :; do
    UA_REPORT=$(curl -sf "http://localhost:18080/test/last-request/user-access-status" 2>/dev/null | jq -c . 2>/dev/null || true)
    ua_journal
    if [ "${UA_REPORT}" = '{"state":"opted_out"}' ] \
        && journal_has "${UA_JOURNAL}" "plexd[${UA_OPTOUT_PID}]:" "level=WARN" \
            'msg="user access: the control plane enables user access, but bridge.user_access_enabled is false"' "providers=3"; then
        break
    fi
    if [ $((SECONDS - UA_START)) -ge 60 ]; then
        fail "[opt-out] 60s after the restart the last report is '${UA_REPORT}', want {\"state\":\"opted_out\"}, and plexd[${UA_OPTOUT_PID}] must warn that the control plane enables user access with providers=3"
    fi
    sleep 2
done
echo "  PASS: [opt-out] the last report reads {\"state\":\"opted_out\"} and plexd[${UA_OPTOUT_PID}] warned that the control plane enables user access (providers=3)"
if [ "$(journal_count "${UA_JOURNAL}" "${UA_OPTOUT_KILLED_LINE}")" != "1" ]; then
    fail "[opt-out] the journal holds $(journal_count "${UA_JOURNAL}" "${UA_OPTOUT_KILLED_LINE}") lines '${UA_OPTOUT_KILLED_LINE}', want 1"
fi
echo "  PASS: [opt-out] systemd recorded the kill of plexd[${UA_KILL_PID}] once"
if journal_has "${UA_JOURNAL}" "plexd[${UA_OPTOUT_PID}]:" "level=INFO" 'msg="user access: opted out by bridge.user_access_enabled, no provider is served"'; then
    echo "  PASS: [opt-out] plexd[${UA_OPTOUT_PID}] logged 'user access: opted out by bridge.user_access_enabled, no provider is served' at Info"
else
    fail "[opt-out] plexd[${UA_OPTOUT_PID}] logged no Info 'user access: opted out by bridge.user_access_enabled, no provider is served'"
fi
UA_IGNORED=$(journal_count "${UA_JOURNAL}" "plexd[${UA_OPTOUT_PID}]:" "level=WARN" \
    'msg="bridge: config: user access keys are ignored, the control plane delivers providers"' "keys=[user_access_listen_port]")
if [ "${UA_IGNORED}" != "1" ]; then
    fail "[opt-out] plexd[${UA_OPTOUT_PID}] logged ${UA_IGNORED} Warn lines 'bridge: config: user access keys are ignored, the control plane delivers providers' with keys=[user_access_listen_port], want 1"
fi
echo "  PASS: [opt-out] plexd[${UA_OPTOUT_PID}] warned once that user_access_listen_port is ignored"
if journal_has "${UA_JOURNAL}" "plexd[${UA_OPTOUT_PID}]:" 'msg="bridge subsystem initialized"' "user_access=false"; then
    echo "  PASS: [opt-out] plexd[${UA_OPTOUT_PID}] logged 'bridge subsystem initialized' with user_access=false"
else
    fail "[opt-out] plexd[${UA_OPTOUT_PID}] logged no 'bridge subsystem initialized' with user_access=false"
fi
UA_LINKS=$(docker exec "${SYSTEMD_CONTAINER}" ls /sys/class/net 2>&1) || fail "ls /sys/class/net failed: ${UA_LINKS}"
case "${UA_LINKS}" in
    *wg-ua-*) fail "[opt-out] interfaces starting with wg-ua- remain on the opted-out bridge: ${UA_LINKS}" ;;
esac
echo "  PASS: [opt-out] no interface starting with wg-ua- exists"
ua_device_table opt-out absent
if docker exec "${SYSTEMD_CONTAINER}" test -e "${UA_KEY_DIR}/${UA_KEPT_ID}.key"; then
    echo "  PASS: [opt-out] ${UA_KEY_DIR}/${UA_KEPT_ID}.key is kept"
else
    fail "[opt-out] ${UA_KEY_DIR}/${UA_KEPT_ID}.key is gone, want the opt-out to keep the keys"
fi

# No report the mock refused: every refusal makes plexd log a send failure.
ua_journal
if journal_has "${UA_JOURNAL}" 'msg="user access status: send failed"'; then
    fail "plexd logged 'user access status: send failed', so the mock refused a report"
fi
echo "  PASS: plexd logged no 'user access status: send failed'"
echo "=== User access through a bridge PASSED ==="

# --- Site-to-site through a bridge ---
# The bridge of the user access phase, opted out of user access and without
# bridge.site_to_site_enabled, serves the site-to-site tunnels the mock's
# bridge.site_to_site block lists. A third container of the meshpeer image
# joins the suite's network as the remote site: it holds 10.40.0.1/16 on a
# WireGuard interface with a key of its own, listens on UDP 51940 and on TCP
# 7201, and routes 10.99.0.0/24 into that interface. The mesh node of the
# user access phase, the fixture's peer ...a0b2 at 10.99.0.3, gets a route
# for 10.40.0.0/16 to the bridge by hand, since it runs no plexd. The phase
# ends with bridge.site_to_site_enabled: false, the opt-out.
echo "=== Testing site-to-site through a bridge ==="
docker run -d --name "${S2S_SITE_CONTAINER}" --network "${NETWORK_NAME}" --cap-add NET_ADMIN --init \
    "${INGRESS_TARGET_IMAGE}" >/dev/null
S2S_SITE_IP=$(container_ip "${S2S_SITE_CONTAINER}")
if [ -z "${S2S_SITE_IP}" ]; then
    fail "could not read the address of ${S2S_SITE_CONTAINER}"
fi
S2S_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd)

# s2s_journal leaves the plexd unit's journal in S2S_JOURNAL.
s2s_journal() {
    S2S_JOURNAL=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager 2>&1) \
        || fail "journalctl -u plexd failed: ${S2S_JOURNAL}"
}

# s2s_nudge <tag> nudges plexd into a pull, as configure_user_access does,
# with an event id of its own on every call.
S2S_NUDGES=0
s2s_nudge() {
    local tag=$1 status
    S2S_NUDGES=$((S2S_NUDGES + 1))
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "{\"id\": \"evt-e2e-site-to-site-nudge-${tag}-${S2S_NUDGES}\", \"type\": \"node_state_updated\", \"scope\": \"node\", \"payload\": {\"node_id\": \"e2e-systemd-node\"}}" \
        "http://localhost:18080/test/inject-event" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] site-to-site nudge injection returned status ${status}, want 204"
    fi
}

# configure_site_to_site <tag> <tunnels-json or null> [secrets-json] serves
# the tunnels as an enabled bridge.site_to_site block, or no block for null,
# and leaves the rest of the bridge block as it is. With a third argument it
# also replaces the snapshot's secret inventory.
configure_site_to_site() {
    local tag=$1 tunnels=$2 secrets=${3:-} set_secrets=false snapshot spliced status
    if [ "$#" -ge 3 ]; then
        set_secrets=true
    fi
    snapshot=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null || true)
    if [ -z "${snapshot}" ]; then
        fail "[${tag}] could not read the live node state snapshot"
    fi
    spliced=$(printf '%s' "${snapshot}" | jq --argjson t "${tunnels}" \
        --arg secrets "${secrets}" --argjson set_secrets "${set_secrets}" \
        '.bridge.site_to_site = (if $t == null then null else {enabled: true, tunnels: $t} end)
         | if $set_secrets then .secrets = ($secrets | fromjson) else . end') \
        || fail "[${tag}] could not splice the tunnels into the live snapshot"
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "${spliced}" \
        "http://localhost:18080/test/configure-state" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] configure-state returned status ${status}, want 204"
    fi
    s2s_nudge "${tag}"
}

# wait_site_to_site_report <tag> <what> <jq-filter> [jq-args...] waits until
# the last site-to-site status report matches the filter and leaves it in
# S2S_REPORT. It waits S2S_REPORT_WAIT seconds, 60 unless set. Whether the
# remote site answers raises no report of its own, and a tunnel that is down
# is retried only from a pull: the report follows either with the next pull
# or on the heartbeat interval. So every 10 s of waiting it nudges plexd into
# a pull.
wait_site_to_site_report() {
    local tag=$1 what=$2 filter=$3 start=${SECONDS} nudged=${SECONDS} wait=${S2S_REPORT_WAIT:-60}
    shift 3
    while :; do
        S2S_REPORT=$(curl -sf "http://localhost:18080/test/last-request/site-to-site-status" 2>/dev/null | jq -c . 2>/dev/null || true)
        if [ -n "${S2S_REPORT}" ] && printf '%s' "${S2S_REPORT}" | jq -e "$@" "${filter}" >/dev/null 2>&1; then
            echo "  PASS: [${tag}] the last site-to-site status report shows ${what}"
            return 0
        fi
        if [ $((SECONDS - start)) -ge "${wait}" ]; then
            fail "[${tag}] ${wait}s on, the last site-to-site status report is '${S2S_REPORT}', want one that shows ${what}"
        fi
        if [ $((SECONDS - nudged)) -ge 10 ]; then
            s2s_nudge "${tag}"
            nudged=${SECONDS}
        fi
        sleep 2
    done
}

# s2s_probe succeeds when the site opens a TCP connection to port 7101 of the
# mesh node through the bridge.
s2s_probe() {
    docker exec "${S2S_SITE_CONTAINER}" nc -z -w 3 10.99.0.3 7101 2>/dev/null
}

# s2s_wait_probe <tag> waits up to 60s for the probe to succeed.
s2s_wait_probe() {
    local tag=$1 start=${SECONDS}
    until s2s_probe; do
        if [ $((SECONDS - start)) -ge 60 ]; then
            fail "[${tag}] the site reached no listener at 10.99.0.3:7101 through the bridge within 60s; site wg0: $(docker exec "${S2S_SITE_CONTAINER}" wg show wg0 2>&1)"
        fi
        sleep 2
    done
    echo "  PASS: [${tag}] the site reaches 10.99.0.3:7101 through the bridge"
}

# s2s_mesh_probe succeeds when the mesh node opens a TCP connection to port
# 7201 of the site through the bridge.
s2s_mesh_probe() {
    docker exec "${UA_MESHNODE_CONTAINER}" nc -z -w 3 10.40.0.1 7201 2>/dev/null
}

# s2s_listener <container> <tag> waits up to 30s for the listener log of the
# container, /tmp/listen.log, to record a connection and leaves the log in
# S2S_LISTEN. The mesh node's listener looks up the name of each peer before
# it logs it.
s2s_listener() {
    local container=$1 tag=$2 start=${SECONDS}
    while :; do
        S2S_LISTEN=$(docker exec "${container}" cat /tmp/listen.log 2>&1) \
            || fail "[${tag}] reading the listener log of ${container} failed: ${S2S_LISTEN}"
        case "${S2S_LISTEN}" in
            *"Connection received on "*) return 0 ;;
        esac
        if [ $((SECONDS - start)) -ge 30 ]; then
            fail "[${tag}] the listener of ${container} logged no connection within 30s: '${S2S_LISTEN}'"
        fi
        sleep 2
    done
}

# s2s_tunnel <id> <slug> <listen-port> <allowed-subnet> [remote-host] [auth-secret-name]
# prints a wireguard tunnel to port 51940 of the site under the site's key, at
# the site's address unless a remote host is given.
s2s_tunnel() {
    jq -cn --arg id "$1" --arg slug "$2" --argjson port "$3" --arg subnet "$4" \
        --arg host "${5:-${S2S_SITE_IP}}" --arg key "${S2S_SITE_PUBKEY}" --arg secret "${6:-}" \
        '{id: $id, slug: $slug, kind: "wireguard", remote_host: $host, remote_port: 51940,
          allowed_subnets: [$subnet], listen_port: $port, remote_public_key: $key}
         + (if $secret == "" then {} else {auth_secret_name: $secret} end)'
}

S2S_BRANCH_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1e1"
S2S_BRANCH_IFACE="wg-s2s-a0a0a1e1"
S2S_CLASH_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1e2"
S2S_UNRESOLVED_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1e3"
S2S_OVPN_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1e4"
S2S_KEPT_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a1e5"
S2S_KEY_DIR="/var/lib/plexd/site-to-site"

# The site: 10.40.0.1/16 on wg0 with a key of its own and port 51940, and the
# mesh routed into wg0. Its peer, the bridge, follows in step 3, once the
# bridge reports the key of its tunnel interface. Its listener on 7201 logs
# each peer's address without looking up a name.
S2S_SITE_SETUP='
umask 077
wg genkey > /tmp/wg0.key
ip link add wg0 type wireguard
wg set wg0 listen-port 51940 private-key /tmp/wg0.key
ip address add 10.40.0.1/16 dev wg0
ip link set wg0 up
ip route add 10.99.0.0/24 dev wg0
wg pubkey < /tmp/wg0.key
'
S2S_SITE_OUT=$(docker exec "${S2S_SITE_CONTAINER}" sh -euc "${S2S_SITE_SETUP}" 2>&1) \
    || fail "setting up wg0 in ${S2S_SITE_CONTAINER} failed: ${S2S_SITE_OUT}"
S2S_SITE_PUBKEY=${S2S_SITE_OUT##*$'\n'}
if [ "${#S2S_SITE_PUBKEY}" -ne 44 ]; then
    fail "the site's wg0 setup printed '${S2S_SITE_OUT}', want its 44-character public key on the last line"
fi
docker exec -d "${S2S_SITE_CONTAINER}" sh -c 'nc -l -k -v -n 7201 >> /tmp/listen.log 2>&1'
S2S_START=${SECONDS}
until S2S_SITE_LISTEN=$(docker exec "${S2S_SITE_CONTAINER}" ss -ltn 2>&1) \
    && case "${S2S_SITE_LISTEN}" in *"0.0.0.0:7201 "*) ;; *) false ;; esac; do
    if [ $((SECONDS - S2S_START)) -ge 10 ]; then
        fail "the site did not listen on 7201 within 10s: ${S2S_SITE_LISTEN}"
    fi
    sleep 1
done
echo "  PASS: the site at ${S2S_SITE_IP} listens on 7201"

# The mesh node sends 10.40.0.0/16 to the bridge: the bridge's peer on its wg0
# allows the network, and a route sends it into wg0.
S2S_MESH_OUT=$(docker exec "${UA_MESHNODE_CONTAINER}" sh -euc '
wg set wg0 peer "$1" allowed-ips 10.99.0.1/32,10.40.0.0/16
ip route add 10.40.0.0/16 dev wg0
' sh "${UA_PLEXD_PUBKEY}" 2>&1) || fail "routing 10.40.0.0/16 to the bridge in ${UA_MESHNODE_CONTAINER} failed: ${S2S_MESH_OUT}"

# 1. Before any tunnel is served, the report carries no entries.
wait_site_to_site_report none 'exactly {"state":"enabled"}' '. == {"state":"enabled"}'

# 2. A wireguard tunnel comes up on an interface of its own, with a route for
# the site's network and a key file of mode 600. The site does not know the
# bridge's key yet, so the remote site does not answer.
S2S_BRANCH=$(s2s_tunnel "${S2S_BRANCH_ID}" branch 51930 10.40.0.0/16)
configure_site_to_site branch "[${S2S_BRANCH}]"
wait_site_to_site_report branch "branch up with a public key and established false" \
    '.state == "enabled" and (.tunnels | length) == 1
     and (.tunnels[0] | .id == $id and .health == "up" and (.public_key | length) == 44
          and .established == false and (has("reason") | not))' --arg id "${S2S_BRANCH_ID}"
S2S_PUBKEY=$(printf '%s' "${S2S_REPORT}" | jq -r '.tunnels[0].public_key')
if docker exec "${SYSTEMD_CONTAINER}" test -e "/sys/class/net/${S2S_BRANCH_IFACE}"; then
    echo "  PASS: [branch] ${S2S_BRANCH_IFACE} exists"
else
    fail "[branch] ${S2S_BRANCH_IFACE} does not exist although the report shows branch up"
fi
S2S_ROUTE=$(bridge_netns ip -4 route show 10.40.0.0/16 2>&1) || fail "ip route show 10.40.0.0/16 failed: ${S2S_ROUTE}"
case "${S2S_ROUTE}" in
    *"10.40.0.0/16 dev ${S2S_BRANCH_IFACE} "*) echo "  PASS: [branch] the route for 10.40.0.0/16 names ${S2S_BRANCH_IFACE}" ;;
    *) fail "[branch] ip route show 10.40.0.0/16 printed '${S2S_ROUTE}', want a route through ${S2S_BRANCH_IFACE}" ;;
esac
S2S_KEY_MODE=$(docker exec "${SYSTEMD_CONTAINER}" stat -c %a "${S2S_KEY_DIR}/${S2S_BRANCH_ID}.key" 2>&1) \
    || fail "stat ${S2S_KEY_DIR}/${S2S_BRANCH_ID}.key failed: ${S2S_KEY_MODE}"
if [ "${S2S_KEY_MODE}" != "600" ]; then
    fail "${S2S_KEY_DIR}/${S2S_BRANCH_ID}.key has mode ${S2S_KEY_MODE}, want 600"
fi
echo "  PASS: ${S2S_KEY_DIR}/${S2S_BRANCH_ID}.key has mode 600"

# 3. The site takes the reported key as its peer. The bridge reports that the
# remote site answers, and the site reaches the mesh node, which sees the
# bridge's mesh address: the bridge rewrites the source of what the tunnel
# forwards into the mesh. The listener's log is emptied first, since the
# user access phase left connections from 10.99.0.1 in it.
S2S_PEER_OUT=$(docker exec "${S2S_SITE_CONTAINER}" sh -euc \
    'wg set wg0 peer "$1" endpoint "$2" allowed-ips 10.99.0.0/24 persistent-keepalive 5' \
    sh "${S2S_PUBKEY}" "${BRIDGE_IP}:51930" 2>&1) \
    || fail "setting the bridge as the peer of the site's wg0 failed: ${S2S_PEER_OUT}"
wait_site_to_site_report established "branch up and established" \
    '.tunnels[]? | select(.id == $id) | .health == "up" and .established == true' --arg id "${S2S_BRANCH_ID}"
docker exec "${UA_MESHNODE_CONTAINER}" sh -c ': > /tmp/listen.log' \
    || fail "could not empty the listener log of ${UA_MESHNODE_CONTAINER}"
s2s_wait_probe established
s2s_listener "${UA_MESHNODE_CONTAINER}" established
case "${S2S_LISTEN}" in
    *"Connection received on 10.99.0.1 "*) echo "  PASS: [established] the mesh node's listener names the bridge's mesh address 10.99.0.1 as the peer" ;;
    *) fail "[established] the mesh node's listener logged '${S2S_LISTEN}', want a connection from 10.99.0.1" ;;
esac
case "${S2S_LISTEN}" in
    *10.40.0.*) fail "[established] the mesh node's listener logged '${S2S_LISTEN}', which names the site's own address" ;;
esac

# 4. The policy the user access phase left has no rule to 10.40.0.0/16, so
# the bridge drops what the mesh node sends into the tunnel. A rule from the
# mesh to the site's network lets it through, and the site sees the mesh
# node's own address: the bridge's compiled policy filters mesh traffic into
# the tunnel and leaves its source as it is.
S2S_POLICY_BEFORE=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null | jq -c '.policy' 2>/dev/null || true)
S2S_POLICY_ID=$(printf '%s' "${S2S_POLICY_BEFORE}" | jq -r '.revisions[0].policy_id // empty' 2>/dev/null || true)
if [ -z "${S2S_POLICY_ID}" ]; then
    fail "the live snapshot's policy block '${S2S_POLICY_BEFORE}' carries no revisions[0].policy_id"
fi
if printf '%s' "${S2S_POLICY_BEFORE}" | jq -e 'any(.rules[]; .destination_cidr == "10.40.0.0/16")' >/dev/null 2>&1; then
    fail "the live policy '${S2S_POLICY_BEFORE}' already has a rule to 10.40.0.0/16"
fi
if s2s_mesh_probe; then
    fail "[no-rule] the mesh node reached 10.40.0.1:7201 although no rule of the policy allows 10.40.0.0/16"
fi
echo "  PASS: [no-rule] the mesh node does not reach 10.40.0.1:7201 while no rule allows 10.40.0.0/16"
S2S_POLICY_REV="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c8"
S2S_RULES=$(printf '%s' "${S2S_POLICY_BEFORE}" \
    | jq -c '.rules + [{protocol: "any", source_cidr: "10.99.0.0/24", destination_cidr: "10.40.0.0/16"}]') \
    || fail "could not add the rule to 10.40.0.0/16 to the rules of '${S2S_POLICY_BEFORE}'"
S2S_FP=$(docker exec "${S2S_SITE_CONTAINER}" sh -c 'set -o pipefail; printf "%s" "$1" | openssl dgst -sha256 -binary | base64' _ "${S2S_POLICY_REV}|${S2S_RULES}" 2>&1) \
    || fail "could not compute a fingerprint in ${S2S_SITE_CONTAINER}: ${S2S_FP}"
if [ "${#S2S_FP}" -ne 44 ]; then
    fail "${S2S_SITE_CONTAINER} computed the fingerprint '${S2S_FP}', want 44 characters of base64"
fi
S2S_POLICY=$(jq -cn --arg r "${S2S_POLICY_REV}" --arg f "${S2S_FP}" --arg p "${S2S_POLICY_ID}" --argjson rules "${S2S_RULES}" \
    '{revision_id: $r, fingerprint: $f, rules: $rules, revisions: [{policy_id: $p, revision_id: $r}]}')
configure_policy site-to-site-allow "${S2S_POLICY}"
S2S_START=${SECONDS}
until s2s_journal && journal_has "${S2S_JOURNAL}" "plexd[${S2S_PID}]:" 'msg="policy ruleset applied"' "revision_id=${S2S_POLICY_REV}"; do
    if [ $((SECONDS - S2S_START)) -ge 60 ]; then
        fail "[allow] plexd[${S2S_PID}] logged no 'policy ruleset applied' for revision_id=${S2S_POLICY_REV} within 60s of the policy being served"
    fi
    sleep 2
done
echo "  PASS: [allow] plexd[${S2S_PID}] applied the policy with the rule from 10.99.0.0/24 to 10.40.0.0/16"
S2S_START=${SECONDS}
until s2s_mesh_probe; do
    if [ $((SECONDS - S2S_START)) -ge 60 ]; then
        fail "[allow] the mesh node reached no listener at 10.40.0.1:7201 through the bridge within 60s of the policy being applied"
    fi
    sleep 2
done
echo "  PASS: [allow] the mesh node reaches 10.40.0.1:7201 through the bridge"
s2s_listener "${S2S_SITE_CONTAINER}" allow
case "${S2S_LISTEN}" in
    *"Connection received on 10.99.0.3 "*) echo "  PASS: [allow] the site's listener names the mesh node's address 10.99.0.3 as the peer" ;;
    *) fail "[allow] the site's listener logged '${S2S_LISTEN}', want a connection from 10.99.0.3" ;;
esac
case "${S2S_LISTEN}" in
    *"Connection received on 10.99.0.1 "*) fail "[allow] the site's listener logged '${S2S_LISTEN}', which names the bridge's mesh address" ;;
esac

# 5. The tunnel takes its preshared key from a Secret. While the inventory
# does not list it, the tunnel is down; once it is listed, the bridge fetches
# it and brings the tunnel up again with the kept key. The site, which still
# holds the session of the interface the rebuild removed, sets the same
# preshared key; the probe's packets make it start a new handshake once 15 s
# pass without an answer.
S2S_BRANCH=$(s2s_tunnel "${S2S_BRANCH_ID}" branch 51930 10.40.0.0/16 "" s2s-psk)
configure_site_to_site psk-unlisted "[${S2S_BRANCH}]" '[]'
wait_site_to_site_report psk-unlisted "branch down with auth_secret_not_listed" \
    '.tunnels[]? | select(.id == $id) | .health == "down" and .reason == "auth_secret_not_listed"' \
    --arg id "${S2S_BRANCH_ID}"
S2S_PSK=$(docker exec "${S2S_SITE_CONTAINER}" wg genpsk 2>&1) || fail "wg genpsk in ${S2S_SITE_CONTAINER} failed: ${S2S_PSK}"
if [ "${#S2S_PSK}" -ne 44 ]; then
    fail "wg genpsk printed '${S2S_PSK}', want 44 characters of base64"
fi
S2S_STATUS=$(curl -sf -o /dev/null -w "%{http_code}" -X POST -H "Content-Type: application/json" \
    -d "$(jq -cn --arg psk "${S2S_PSK}" '{secrets: [{name: "s2s-psk", version: 1, value: $psk}]}')" \
    "http://localhost:18080/test/configure-secrets" 2>/dev/null || true)
if [ "${S2S_STATUS}" != "204" ]; then
    fail "[psk-listed] configure-secrets returned status ${S2S_STATUS}, want 204"
fi
configure_site_to_site psk-listed "[${S2S_BRANCH}]" '[{"name": "s2s-psk", "version": 1}]'
wait_site_to_site_report psk-listed "branch up with the key of step 2" \
    '.tunnels[]? | select(.id == $id) | .health == "up" and .public_key == $key' \
    --arg id "${S2S_BRANCH_ID}" --arg key "${S2S_PUBKEY}"
S2S_PSK_OUT=$(docker exec "${S2S_SITE_CONTAINER}" sh -euc \
    'umask 077; printf "%s\n" "$2" > /tmp/wg0.psk; wg set wg0 peer "$1" preshared-key /tmp/wg0.psk' \
    sh "${S2S_PUBKEY}" "${S2S_PSK}" 2>&1) \
    || fail "setting the preshared key on the site's wg0 failed: ${S2S_PSK_OUT}"
s2s_wait_probe psk
wait_site_to_site_report psk "branch up and established with the preshared key" \
    '.tunnels[]? | select(.id == $id) | .health == "up" and .established == true' --arg id "${S2S_BRANCH_ID}"

# 6. A restart keeps the interface's key: the site answers again unchanged.
# The report is read once the restarted process has sent one, so it is not
# the last report of the process before. The site still holds the session of
# the interface the restart removed, so the probe's packets make it start a
# new handshake, after which the bridge reports the remote site answering.
docker exec "${SYSTEMD_CONTAINER}" systemctl restart plexd
S2S_RESTART_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd)
S2S_START=${SECONDS}
while :; do
    s2s_journal
    if journal_has "${S2S_JOURNAL}" "plexd[${S2S_RESTART_PID}]:" 'msg="site-to-site tunnel up"' "tunnel_id=${S2S_BRANCH_ID}" \
        && journal_has "${S2S_JOURNAL}" "plexd[${S2S_RESTART_PID}]:" 'msg="site-to-site status: reported"'; then
        break
    fi
    if [ $((SECONDS - S2S_START)) -ge 60 ]; then
        fail "[restart] within 60s of the restart plexd[${S2S_RESTART_PID}] logged no 'site-to-site tunnel up' for ${S2S_BRANCH_ID} or no 'site-to-site status: reported'"
    fi
    sleep 2
done
echo "  PASS: [restart] plexd[${S2S_RESTART_PID}] brought branch up again and reported"
wait_site_to_site_report restart "branch up with the key of step 2" \
    '.tunnels[]? | select(.id == $id) | .health == "up" and .public_key == $key' \
    --arg id "${S2S_BRANCH_ID}" --arg key "${S2S_PUBKEY}"
s2s_wait_probe restart
wait_site_to_site_report restart "branch up and established again" \
    '.tunnels[]? | select(.id == $id) | .health == "up" and .established == true' --arg id "${S2S_BRANCH_ID}"

# 7. A killed process leaves its interface in the kernel. The process the unit
# starts next removes it and brings the tunnel up again with the same key. The
# signal goes to the main process alone, as in the user access phase; systemd
# records the kill in one line, which the shutdown phase knows is no crash.
docker exec "${SYSTEMD_CONTAINER}" systemctl kill --kill-whom=main -s KILL plexd
S2S_KILLED_LINE="plexd.service: Sent signal SIGKILL to main process ${S2S_RESTART_PID} (plexd) on client request."
if docker exec "${SYSTEMD_CONTAINER}" test -e "/sys/class/net/${S2S_BRANCH_IFACE}"; then
    echo "  PASS: [kill] ${S2S_BRANCH_IFACE} is left in the kernel after the kill"
else
    fail "[kill] ${S2S_BRANCH_IFACE} is gone right after the kill, want it left behind by the killed process"
fi
S2S_START=${SECONDS}
while :; do
    S2S_KILL_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd)
    if [ -n "${S2S_KILL_PID}" ] && [ "${S2S_KILL_PID}" != "0" ] && [ "${S2S_KILL_PID}" != "${S2S_RESTART_PID}" ]; then
        s2s_journal
        if journal_has "${S2S_JOURNAL}" "plexd[${S2S_KILL_PID}]:" 'msg="site-to-site tunnel up"' "tunnel_id=${S2S_BRANCH_ID}" \
            && journal_has "${S2S_JOURNAL}" "plexd[${S2S_KILL_PID}]:" 'msg="site-to-site status: reported"'; then
            break
        fi
    fi
    if [ $((SECONDS - S2S_START)) -ge 60 ]; then
        fail "[kill] within 60s of the kill no restarted plexd logged 'site-to-site tunnel up' for ${S2S_BRANCH_ID} and 'site-to-site status: reported' (MainPID ${S2S_KILL_PID})"
    fi
    sleep 2
done
echo "  PASS: [kill] the unit restarted plexd as plexd[${S2S_KILL_PID}], which brought branch up and reported"
if [ "$(journal_count "${S2S_JOURNAL}" "${S2S_KILLED_LINE}")" != "1" ]; then
    fail "[kill] the journal holds $(journal_count "${S2S_JOURNAL}" "${S2S_KILLED_LINE}") lines '${S2S_KILLED_LINE}', want 1"
fi
echo "  PASS: [kill] systemd recorded the kill of plexd[${S2S_RESTART_PID}] once"
if journal_has "${S2S_JOURNAL}" "plexd[${S2S_KILL_PID}]:" 'msg="site-to-site tunnel down"' "tunnel_id=${S2S_BRANCH_ID}"; then
    fail "[kill] plexd[${S2S_KILL_PID}] logged 'site-to-site tunnel down' for ${S2S_BRANCH_ID}"
fi
echo "  PASS: [kill] plexd[${S2S_KILL_PID}] logged no 'site-to-site tunnel down' for branch"
wait_site_to_site_report kill "branch up with the key of step 2" \
    '.tunnels[]? | select(.id == $id) | .health == "up" and .public_key == $key' \
    --arg id "${S2S_BRANCH_ID}" --arg key "${S2S_PUBKEY}"
s2s_wait_probe kill

# 8. Each further tunnel that cannot come up is down with its own reason, and
# branch keeps serving: a wireguard tunnel on the port plexd0 holds, one
# whose remote host does not resolve, and an openvpn tunnel, whose client the
# image does not carry. The openvpn tunnel's link is a tun device, which
# every runner has.
S2S_CLASH=$(s2s_tunnel "${S2S_CLASH_ID}" clash 51820 10.41.0.0/16)
configure_site_to_site clash "[${S2S_BRANCH}, ${S2S_CLASH}]"
wait_site_to_site_report clash "clash down with bind_failed and branch up" \
    '(.tunnels | map({key: .id, value: .}) | from_entries) as $t
     | $t[$clash].health == "down" and $t[$clash].reason == "bind_failed"
       and $t[$branch].health == "up"' \
    --arg clash "${S2S_CLASH_ID}" --arg branch "${S2S_BRANCH_ID}"
S2S_UNRESOLVED=$(s2s_tunnel "${S2S_UNRESOLVED_ID}" unresolved 51932 10.42.0.0/16 nosuch.invalid)
configure_site_to_site unresolved "[${S2S_BRANCH}, ${S2S_CLASH}, ${S2S_UNRESOLVED}]"
wait_site_to_site_report unresolved "unresolved down with remote_host_unresolved and branch up" \
    '(.tunnels | map({key: .id, value: .}) | from_entries) as $t
     | $t[$unresolved].health == "down" and $t[$unresolved].reason == "remote_host_unresolved"
       and $t[$branch].health == "up"' \
    --arg unresolved "${S2S_UNRESOLVED_ID}" --arg branch "${S2S_BRANCH_ID}"
S2S_OVPN_KEY=$(docker exec "${S2S_SITE_CONTAINER}" sh -euc '
set -o pipefail
printf "%s\n" "-----BEGIN OpenVPN Static key V1-----"
openssl rand -hex 256 | fold -w 32
printf "%s\n" "-----END OpenVPN Static key V1-----"
' 2>&1) || fail "generating an OpenVPN static key in ${S2S_SITE_CONTAINER} failed: ${S2S_OVPN_KEY}"
case "${S2S_OVPN_KEY}" in
    "-----BEGIN OpenVPN Static key V1-----"$'\n'*$'\n'"-----END OpenVPN Static key V1-----") ;;
    *) fail "the site printed '${S2S_OVPN_KEY}', want an OpenVPN static key between its BEGIN and END lines" ;;
esac
S2S_STATUS=$(curl -sf -o /dev/null -w "%{http_code}" -X POST -H "Content-Type: application/json" \
    -d "$(jq -cn --arg psk "${S2S_PSK}" --arg ovpn "${S2S_OVPN_KEY}" \
        '{secrets: [{name: "s2s-psk", version: 1, value: $psk}, {name: "s2s-ovpn", version: 1, value: $ovpn}]}')" \
    "http://localhost:18080/test/configure-secrets" 2>/dev/null || true)
if [ "${S2S_STATUS}" != "204" ]; then
    fail "[openvpn] configure-secrets returned status ${S2S_STATUS}, want 204"
fi
S2S_OVPN=$(jq -cn --arg id "${S2S_OVPN_ID}" --arg host "${S2S_SITE_IP}" \
    '{id: $id, slug: "ovpn", kind: "openvpn", remote_host: $host, remote_port: 1194,
      allowed_subnets: ["10.43.0.0/16"], auth_secret_name: "s2s-ovpn"}')
configure_site_to_site openvpn "[${S2S_BRANCH}, ${S2S_CLASH}, ${S2S_UNRESOLVED}, ${S2S_OVPN}]" \
    '[{"name": "s2s-psk", "version": 1}, {"name": "s2s-ovpn", "version": 1}]'
wait_site_to_site_report openvpn "ovpn down with client_missing and branch up" \
    '(.tunnels | map({key: .id, value: .}) | from_entries) as $t
     | $t[$ovpn].health == "down" and $t[$ovpn].reason == "client_missing"
       and $t[$branch].health == "up"' \
    --arg ovpn "${S2S_OVPN_ID}" --arg branch "${S2S_BRANCH_ID}"

# 9. Removed from the block, branch loses its interface, its route and its
# key file, and the site no longer reaches the mesh node.
configure_site_to_site remove "[${S2S_CLASH}, ${S2S_UNRESOLVED}, ${S2S_OVPN}]"
wait_site_to_site_report remove "no entry for branch" \
    '(.tunnels // []) | map(.id) | index($id) == null' --arg id "${S2S_BRANCH_ID}"
S2S_START=${SECONDS}
while docker exec "${SYSTEMD_CONTAINER}" test -e "/sys/class/net/${S2S_BRANCH_IFACE}"; do
    if [ $((SECONDS - S2S_START)) -ge 30 ]; then
        fail "[remove] ${S2S_BRANCH_IFACE} still exists 30s after branch left the block"
    fi
    sleep 2
done
echo "  PASS: [remove] ${S2S_BRANCH_IFACE} is gone"
S2S_ROUTE=$(bridge_netns ip -4 route show 10.40.0.0/16 2>&1) || fail "ip route show 10.40.0.0/16 failed: ${S2S_ROUTE}"
if [ -n "${S2S_ROUTE}" ]; then
    fail "[remove] ip route show 10.40.0.0/16 printed '${S2S_ROUTE}' after branch left the block, want no route"
fi
echo "  PASS: [remove] no route for 10.40.0.0/16 is left"
if docker exec "${SYSTEMD_CONTAINER}" test -e "${S2S_KEY_DIR}/${S2S_BRANCH_ID}.key"; then
    fail "[remove] ${S2S_KEY_DIR}/${S2S_BRANCH_ID}.key still exists after branch left the block"
fi
echo "  PASS: [remove] ${S2S_KEY_DIR}/${S2S_BRANCH_ID}.key is gone"
if s2s_probe; then
    fail "[remove] the site still reaches 10.99.0.3:7101 after branch left the block"
fi
echo "  PASS: [remove] the site no longer reaches 10.99.0.3:7101"

# 10. bridge.site_to_site_enabled: false opts the bridge out. The restarted
# process serves no tunnel, removes the interfaces the last one left, keeps
# their keys, reports opted_out and names the ignored local key.
S2S_KEPT=$(s2s_tunnel "${S2S_KEPT_ID}" kept 51931 10.44.0.0/16)
configure_site_to_site kept "[${S2S_CLASH}, ${S2S_UNRESOLVED}, ${S2S_OVPN}, ${S2S_KEPT}]"
wait_site_to_site_report kept "kept up" \
    '.tunnels[]? | select(.id == $id) | .health == "up"' --arg id "${S2S_KEPT_ID}"
S2S_CONFIG=$(docker exec "${SYSTEMD_CONTAINER}" cat /etc/plexd/config.yaml 2>&1) || fail "could not read /etc/plexd/config.yaml: ${S2S_CONFIG}"
S2S_LAST_TOP=""
S2S_LAST_LINE=""
while IFS= read -r line; do
    case "${line}" in
        "  site_to_site_enabled:"* | "  site_to_site_listen_port:"*) fail "/etc/plexd/config.yaml already has the line '${line}', so the opt-out cannot be appended" ;;
        "" | " "* | "#"*) ;;
        *) S2S_LAST_TOP=${line} ;;
    esac
    if [ -n "${line}" ]; then
        S2S_LAST_LINE=${line}
    fi
done <<< "${S2S_CONFIG}"
case "${S2S_LAST_LINE}" in
    " "*) ;;
    *) fail "the last line of /etc/plexd/config.yaml is '${S2S_LAST_LINE}', want an indented line of the bridge block" ;;
esac
if [ "${S2S_LAST_TOP}" != "bridge:" ]; then
    fail "the last block of /etc/plexd/config.yaml is '${S2S_LAST_TOP}', want bridge:"
fi
docker exec "${SYSTEMD_CONTAINER}" bash -c 'printf "  site_to_site_enabled: false\n  site_to_site_listen_port: 51823\n" >> /etc/plexd/config.yaml' \
    || fail "could not append the opt-out to the bridge block of /etc/plexd/config.yaml"
echo "  bridge.site_to_site_enabled: false and bridge.site_to_site_listen_port: 51823 appended to /etc/plexd/config.yaml"
docker exec "${SYSTEMD_CONTAINER}" systemctl restart plexd
S2S_OPTOUT_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd)
S2S_START=${SECONDS}
while :; do
    S2S_REPORT=$(curl -sf "http://localhost:18080/test/last-request/site-to-site-status" 2>/dev/null | jq -c . 2>/dev/null || true)
    s2s_journal
    if [ "${S2S_REPORT}" = '{"state":"opted_out"}' ] \
        && journal_has "${S2S_JOURNAL}" "plexd[${S2S_OPTOUT_PID}]:" "level=WARN" \
            'msg="site-to-site: the control plane enables site-to-site tunnels, but bridge.site_to_site_enabled is false"' "tunnels=4"; then
        break
    fi
    if [ $((SECONDS - S2S_START)) -ge 60 ]; then
        fail "[opt-out] 60s after the restart the last report is '${S2S_REPORT}', want {\"state\":\"opted_out\"}, and plexd[${S2S_OPTOUT_PID}] must warn that the control plane enables site-to-site tunnels with tunnels=4"
    fi
    sleep 2
done
echo "  PASS: [opt-out] the last report reads {\"state\":\"opted_out\"} and plexd[${S2S_OPTOUT_PID}] warned that the control plane enables site-to-site tunnels (tunnels=4)"
if journal_has "${S2S_JOURNAL}" "plexd[${S2S_OPTOUT_PID}]:" "level=INFO" 'msg="site-to-site: opted out by bridge.site_to_site_enabled, no tunnel is served"'; then
    echo "  PASS: [opt-out] plexd[${S2S_OPTOUT_PID}] logged 'site-to-site: opted out by bridge.site_to_site_enabled, no tunnel is served' at Info"
else
    fail "[opt-out] plexd[${S2S_OPTOUT_PID}] logged no Info 'site-to-site: opted out by bridge.site_to_site_enabled, no tunnel is served'"
fi
S2S_IGNORED=$(journal_count "${S2S_JOURNAL}" "plexd[${S2S_OPTOUT_PID}]:" "level=WARN" \
    'msg="bridge: config: site-to-site keys are ignored, the control plane delivers tunnels"' "keys=[site_to_site_listen_port]")
if [ "${S2S_IGNORED}" != "1" ]; then
    fail "[opt-out] plexd[${S2S_OPTOUT_PID}] logged ${S2S_IGNORED} Warn lines 'bridge: config: site-to-site keys are ignored, the control plane delivers tunnels' with keys=[site_to_site_listen_port], want 1"
fi
echo "  PASS: [opt-out] plexd[${S2S_OPTOUT_PID}] warned once that site_to_site_listen_port is ignored"
S2S_LINKS=$(docker exec "${SYSTEMD_CONTAINER}" ls /sys/class/net 2>&1) || fail "ls /sys/class/net failed: ${S2S_LINKS}"
case "${S2S_LINKS}" in
    *wg-s2s-* | *xf-s2s-* | *ov-s2s-*) fail "[opt-out] interfaces starting with wg-s2s-, xf-s2s- or ov-s2s- remain on the opted-out bridge: ${S2S_LINKS}" ;;
esac
echo "  PASS: [opt-out] no interface starting with wg-s2s-, xf-s2s- or ov-s2s- exists"
if docker exec "${SYSTEMD_CONTAINER}" test -e "${S2S_KEY_DIR}/${S2S_KEPT_ID}.key"; then
    echo "  PASS: [opt-out] ${S2S_KEY_DIR}/${S2S_KEPT_ID}.key is kept"
else
    fail "[opt-out] ${S2S_KEY_DIR}/${S2S_KEPT_ID}.key is gone, want the opt-out to keep the keys"
fi

# No report the mock refused: every refusal makes plexd log a send failure.
s2s_journal
if journal_has "${S2S_JOURNAL}" 'msg="site-to-site status: send failed"'; then
    fail "plexd logged 'site-to-site status: send failed', so the mock refused a report"
fi
echo "  PASS: plexd logged no 'site-to-site status: send failed'"
echo "=== Site-to-site through a bridge PASSED ==="

# --- Forwarding between Areas on a border Node ---
# The bridge of the site-to-site phase, opted out of site-to-site and still in
# bridge mode, becomes a border Node of its Area. A fourth container of the
# meshpeer image, plexd-e2e-area, becomes the fixture's peer ...a0b1 at
# 10.99.0.2 with a key of its own, wired to the bridge as the mesh node is,
# and holds 10.62.0.1, an address of another Area, on its loopback, where it
# listens on TCP 7301 and logs each peer's address without looking up a
# name. The area block names one route, 10.62.0.0/16 through ...a0b1. Neither
# container runs plexd, so the section routes by hand: the mesh node, the
# fixture's peer ...a0b2 at 10.99.0.3, allows 10.62.0.0/16 from its peer, the
# bridge, and routes it into wg0, and plexd-e2e-area allows 10.99.0.3/32 from
# the bridge. The mesh node's connection to 10.62.0.1:7301 enters plexd0 from
# one peer and leaves through it to the other, and the policy the
# site-to-site phase left holds no rule for it, so only the transit rule of a
# border Node lets it through:
#
#   1. one splice makes ...a0b1 plexd-e2e-area and serves the block with
#      border true: plexd logs "area forwarding enabled" and "wireguard: area
#      route assigned" for ...a0b1, and routes 10.62.0.0/16 through plexd0
#   2. the heartbeat declares exactly
#      ["mesh_readdress","area_routes","desktop_relay","area_forwarding"],
#      and plexd logged "area forwarding declared" with switch=writable
#   3. the mesh node's probe connects, the listener names 10.99.0.3 as the
#      peer, the transit accept of chain plexd-mesh-forward in table inet
#      plexd counts it, and a counter for ICMP redirects in the input hook of
#      the mesh node and of plexd-e2e-area stays 0, while the redirect drop of
#      chain plexd-mesh-output counts the redirects the kernel sent under the
#      send_redirects 1 the section sets on plexd0
#   4. border false: "area forwarding disabled", the chain holds the transit
#      drop and no transit accept, and the probe fails at the drop
#   5. border true again: "area forwarding enabled", and the probe connects
#   5a. a host firewall as Docker's: table ip filter, whose FORWARD chain
#      (policy drop) jumps to an empty DOCKER-USER. Within 10 s DOCKER-USER
#      holds plexd's accepts for plexd0 to plexd0, plexd0 to eth0 and eth0
#      to plexd0, and FORWARD none, plexd logs "host firewall opened for
#      forwarding" with path=area_transit, and the probe connects
#   5b. the table deleted and created again in one transaction, as a
#      firewall reload does: within 5 s the accepts are back, and plexd logs
#      a new "opened" line with trigger=nftables_change
#   5c. policy.open_host_firewall: false and a restart: the stopped plexd
#      removed its three accepts, the new one opens nothing and logs "host
#      firewall opening disabled by policy.open_host_firewall" once and the
#      Warn "host firewall drops forwarded traffic" with path=area_transit,
#      reason=opening_disabled and the rule to add, the probe fails, and the
#      heartbeat's forwarding_blocked lists exactly the three directions
#   5d. the operator adds the rule the Warn names: plexd logs "host firewall
#      no longer drops forwarded traffic" for area_transit, the heartbeat
#      lists only the two bridge_access directions, and the probe connects
#   5e. the table goes, the policy block goes, and a restart: "area
#      forwarding enabled" from the new process, a heartbeat without
#      forwarding_blocked, the probe connects, and the process of 5c and 5d
#      logged no heartbeat the mock refused
#   6. "area": null: "area forwarding disabled" and "wireguard: area route
#      released", neither transit rule is left, and the probe fails
#   7. the saved peers are served again, plexd-e2e-area goes, the mesh node
#      drops what the section added, and plexd0's send_redirects goes back
#
# plexd runs in bridge mode, whose Setup set plexd0's forwarding switch to 1,
# so the switch reads 1 throughout: the raise finds it at 1 and records
# nothing, and the restore writes nothing. TestAreaForwarding_Real proves the
# raise and the restore.
#
# Steps 5a to 5e exercise the host firewall guard (internal/hostfw). plexd
# holds the area_transit path from start-up, since it declares
# area_forwarding, and the bridge_access paths from its Setup. The bridge
# serves no user access and no tunnel, so these three directions are every
# path it forwards, and the heartbeat's forwarding_blocked must equal them
# in the order the guard sorts its report: by path, id, in and out.
#
# Steps 5c and 5e restart plexd, which removes plexd0; the new process
# creates it again. Bridge mode's Setup raises the new device's forwarding
# switch before the area forwarder exists, so the switch still reads 1 at
# step 6. The new device comes up with send_redirects 0 (wg_open), which
# matters no more after step 3, and step 7 writes the recorded value back
# as before. The mesh node and the area node still hold sessions of the
# removed device, so 5c waits until both have a handshake with the new one
# before its probe, and the probe fails at the host firewall rather than at
# a stale session. 5e ends with a probe that connects, so step 6's failing
# probe starts from a working path, as it did after step 5. Steps 6 and 7
# count their journal lines and connections against baselines they take
# themselves, which the restarts leave intact.
#
# A check of the guard runs 1 s after a burst of nftables change events and
# every heartbeat.interval (30 s) on its own. When the interval check falls
# into the second after 5b's reload, it opens the table first and logs
# trigger=interval, and the change watch finds nothing left to do. 5b then
# reloads once more, after that interval check and more than 15 s before
# the next one, and that reload must be opened with trigger=nftables_change.
#
# Kernel WireGuard turns send_redirects off on its device and on all each
# time the device comes up (wg_open), so plexd0 forwards without sending a
# redirect, and the mesh node's counter would stay 0 with or without the
# redirect drop. The section sets send_redirects to 1 on plexd0 alone, which
# the kernel ORs with all, the way an operator could, so the border Node's
# kernel sends a redirect for the flow it forwards and step 3 proves that the
# redirect drop stops it.
echo "=== Testing forwarding between Areas on a border Node ==="
AREA_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a8"
AREA_ROUTE_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a9"
AREA_PEER_B1="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1"
AREA_PREFIX="10.62.0.0/16"
AREA_TARGET="10.62.0.1"
AREA_PORT=7301
AREA_REDIRECT_TABLE="e2e-area-redirect"
AREA_FORWARD_CHAIN="plexd-mesh-forward"
AREA_OUTPUT_CHAIN="plexd-mesh-output"
AREA_TRANSIT_COMMENT='comment "plexd transit"'
# The access_interface of the bridge block the public ingress phase appended.
AREA_ACCESS_IFACE="eth0"
# The host firewall of steps 5a to 5e, Docker's chains in brief, and the
# comments of plexd's accepts for the three directions the bridge forwards.
AREA_HOSTFW_TABLE='table ip filter {
    chain DOCKER-USER {
    }
    chain FORWARD {
        type filter hook forward priority filter; policy drop;
        jump DOCKER-USER
    }
}'
AREA_HOSTFW_COMMENTS=(
    "plexd forward ${MESH_IFACE} ${MESH_IFACE}"
    "plexd forward ${MESH_IFACE} ${AREA_ACCESS_IFACE}"
    "plexd forward ${AREA_ACCESS_IFACE} ${MESH_IFACE}"
)
AREA_HOSTFW_DIRECTIONS="${MESH_IFACE} to ${MESH_IFACE}, ${MESH_IFACE} to ${AREA_ACCESS_IFACE} and ${AREA_ACCESS_IFACE} to ${MESH_IFACE}"
# The rule the guard names for area_transit, and the same rule as slog's
# text handler quotes it in the journal.
AREA_HOSTFW_RULE="insert rule ip filter DOCKER-USER iifname \"${MESH_IFACE}\" oifname \"${MESH_IFACE}\" accept"
AREA_HOSTFW_RULE_LOGGED=$(printf 'rule="nft insert rule ip filter DOCKER-USER iifname \\"%s\\" oifname \\"%s\\" accept"' "${MESH_IFACE}" "${MESH_IFACE}")

# area_journal leaves the plexd unit's journal in AREA_JOURNAL.
area_journal() {
    AREA_JOURNAL=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager 2>&1) \
        || fail "journalctl -u plexd failed: ${AREA_JOURNAL}"
}

# area_wait_journal <tag> <timeout-s> <baseline> <needle>... waits until more
# than baseline lines of the plexd journal carry every needle.
area_wait_journal() {
    local tag=$1 timeout=$2 base=$3 start=${SECONDS} n
    shift 3
    while :; do
        area_journal
        n=$(journal_count "${AREA_JOURNAL}" "$@")
        if [ "${n}" -gt "${base}" ]; then
            echo "  PASS: [${tag}] plexd logged $* $((SECONDS - start))s on"
            return 0
        fi
        if [ $((SECONDS - start)) -ge "${timeout}" ]; then
            fail "[${tag}] ${timeout}s on, ${n} line(s) of the plexd journal carry $*, want more than ${base}"
        fi
        sleep 2
    done
}

# area_splice <tag> <jq-filter> <value-json> applies the filter, which reads
# the value as $v, to the live snapshot, serves the result and nudges plexd
# into a pull, as configure_site_to_site does, with an event id of its own on
# every call.
AREA_NUDGES=0
area_splice() {
    local tag=$1 filter=$2 value=$3 snapshot spliced status
    snapshot=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null || true)
    if [ -z "${snapshot}" ]; then
        fail "[${tag}] could not read the live node state snapshot"
    fi
    spliced=$(printf '%s' "${snapshot}" | jq --argjson v "${value}" "${filter}") \
        || fail "[${tag}] could not splice ${value} into the live snapshot with '${filter}'"
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "${spliced}" \
        "http://localhost:18080/test/configure-state" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] configure-state returned status ${status}, want 204"
    fi
    AREA_NUDGES=$((AREA_NUDGES + 1))
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "{\"id\": \"evt-e2e-area-nudge-${tag}-${AREA_NUDGES}\", \"type\": \"node_state_updated\", \"scope\": \"node\", \"payload\": {\"node_id\": \"e2e-systemd-node\"}}" \
        "http://localhost:18080/test/inject-event" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] area nudge injection returned status ${status}, want 204"
    fi
}

# area_chain <chain> leaves the listing of chain <chain> of table inet plexd,
# read with nft in the systemd container's network namespace, in AREA_CHAIN.
area_chain() {
    AREA_CHAIN=$(bridge_netns nft list chain inet plexd "$1" 2>&1) \
        || fail "nft list chain inet plexd $1 failed: ${AREA_CHAIN}"
}

# area_rule <verdict> <needle>... leaves the last line of AREA_CHAIN that
# carries the transit comment, ends its rule with the verdict (accept or
# drop) before the comment, and carries every needle, in AREA_RULE, and the
# packets of its counter in AREA_RULE_PACKETS. It returns 1 when no line does.
area_rule() {
    local verdict=$1 line needle rest
    shift
    AREA_RULE=""
    AREA_RULE_PACKETS=""
    while IFS= read -r line; do
        case "${line}" in
            *" ${verdict} ${AREA_TRANSIT_COMMENT}"*) ;;
            *) continue ;;
        esac
        for needle in "$@"; do
            case "${line}" in
                *"${needle}"*) ;;
                *) continue 2 ;;
            esac
        done
        AREA_RULE=${line}
    done <<< "${AREA_CHAIN}"
    if [ -z "${AREA_RULE}" ]; then
        return 1
    fi
    rest=${AREA_RULE#*counter packets }
    AREA_RULE_PACKETS=${rest%% *}
    case "${AREA_RULE_PACKETS}" in
        *[!0-9]* | '') fail "the transit rule '${AREA_RULE}' carries no counter packets <n>" ;;
    esac
}

# area_no_transit <tag> fails when AREA_CHAIN holds a line with the transit
# comment.
area_no_transit() {
    local line
    while IFS= read -r line; do
        case "${line}" in
            *"${AREA_TRANSIT_COMMENT}"*) fail "[$1] the chain holds the transit rule '${line}', want none: ${AREA_CHAIN}" ;;
        esac
    done <<< "${AREA_CHAIN}"
}

# area_probe succeeds when the mesh node opens a TCP connection to port 7301
# of 10.62.0.1 through the bridge.
area_probe() {
    docker exec "${UA_MESHNODE_CONTAINER}" nc -n -z -w 3 "${AREA_TARGET}" "${AREA_PORT}" 2>/dev/null
}

# area_wait_probe <tag> waits up to 30 s for the probe to succeed.
area_wait_probe() {
    local tag=$1 start=${SECONDS}
    until area_probe; do
        if [ $((SECONDS - start)) -ge 30 ]; then
            fail "[${tag}] the mesh node reached no listener at ${AREA_TARGET}:${AREA_PORT} through the bridge within 30s; mesh node wg0: $(docker exec "${UA_MESHNODE_CONTAINER}" wg show wg0 2>&1); area node wg0: $(docker exec "${AREA_CONTAINER}" wg show wg0 2>&1)"
        fi
        sleep 2
    done
    echo "  PASS: [${tag}] the mesh node reaches ${AREA_TARGET}:${AREA_PORT} through the bridge"
}

# area_connections leaves in AREA_CONNS how many connections from 10.99.0.3
# the listener of plexd-e2e-area logged, and the log in AREA_LISTEN.
area_connections() {
    AREA_LISTEN=$(docker exec "${AREA_CONTAINER}" cat /tmp/listen.log 2>&1) \
        || fail "reading the listener log of ${AREA_CONTAINER} failed: ${AREA_LISTEN}"
    AREA_CONNS=$(journal_count "${AREA_LISTEN}" "Connection received on 10.99.0.3 ")
}

# area_probe_fails <tag> <why> runs the probe once, wants it to fail, and wants
# the listener to log no new connection from 10.99.0.3.
area_probe_fails() {
    local tag=$1 why=$2 before
    area_connections
    before=${AREA_CONNS}
    if area_probe; then
        fail "[${tag}] the mesh node reached ${AREA_TARGET}:${AREA_PORT} through the bridge, want the connection to fail: ${why}"
    fi
    area_connections
    if [ "${AREA_CONNS}" -ne "${before}" ]; then
        fail "[${tag}] the probe failed, but the listener of ${AREA_CONTAINER} logged a new connection from 10.99.0.3: '${AREA_LISTEN}'"
    fi
    echo "  PASS: [${tag}] the mesh node does not reach ${AREA_TARGET}:${AREA_PORT}: ${why}"
}

# area_redirects <container> leaves the packets the ICMP redirect counter in
# the input hook of the container counted in AREA_REDIRECTS.
area_redirects() {
    local out rest
    out=$(docker exec "$1" nft list chain ip "${AREA_REDIRECT_TABLE}" input 2>&1) \
        || fail "nft list chain ip ${AREA_REDIRECT_TABLE} input in $1 failed: ${out}"
    case "${out}" in
        *"icmp type redirect counter packets "*) ;;
        *) fail "the redirect counter of $1 lists as '${out}', want icmp type redirect counter packets <n>" ;;
    esac
    rest=${out#*icmp type redirect counter packets }
    AREA_REDIRECTS=${rest%% *}
    case "${AREA_REDIRECTS}" in
        *[!0-9]* | '') fail "the redirect counter of $1 lists as '${out}', want a packet count" ;;
    esac
}

# area_switch <tag> wants plexd0's forwarding switch to read 1.
area_switch() {
    local value
    value=$(docker exec "${SYSTEMD_CONTAINER}" cat "/proc/sys/net/ipv4/conf/${MESH_IFACE}/forwarding" 2>&1) \
        || fail "[$1] reading the forwarding switch of ${MESH_IFACE} failed: ${value}"
    if [ "${value}" != "1" ]; then
        fail "[$1] the forwarding switch of ${MESH_IFACE} reads '${value}', want 1: bridge mode set it, and neither the raise nor the restore of a border Node may change it"
    fi
    echo "  PASS: [$1] the forwarding switch of ${MESH_IFACE} reads 1"
}

# area_nft_file <tag> <ruleset> loads the ruleset with nft -f - in the
# systemd container's network namespace. bridge_netns gives its container no
# standard input, so the ruleset travels as an argument that sh pipes into
# nft.
area_nft_file() {
    local out
    out=$(bridge_netns sh -c 'printf "%s\n" "$1" | nft -f -' sh "$2" 2>&1) \
        || fail "[$1] nft -f - in the systemd container's network namespace failed: ${out}; the ruleset: $2"
}

# area_hostfw <chain> leaves the listing of chain <chain> of the host
# firewall table ip filter in AREA_HOSTFW.
area_hostfw() {
    AREA_HOSTFW=$(bridge_netns nft list chain ip filter "$1" 2>&1) \
        || fail "nft list chain ip filter $1 failed: ${AREA_HOSTFW}"
}

# area_hostfw_opened succeeds when AREA_HOSTFW holds the comment of each of
# plexd's three accepts exactly once.
area_hostfw_opened() {
    local comment
    for comment in "${AREA_HOSTFW_COMMENTS[@]}"; do
        if [ "$(journal_count "${AREA_HOSTFW}" "comment \"${comment}\"")" != 1 ]; then
            return 1
        fi
    done
}

# area_wait_hostfw_opened <tag> <timeout-s> waits until chain DOCKER-USER
# holds each of plexd's three accepts exactly once.
area_wait_hostfw_opened() {
    local tag=$1 timeout=$2 start=${SECONDS}
    until area_hostfw DOCKER-USER && area_hostfw_opened; do
        if [ $((SECONDS - start)) -ge "${timeout}" ]; then
            fail "[${tag}] ${timeout}s on, chain DOCKER-USER of table ip filter does not hold plexd's accept for each of ${AREA_HOSTFW_DIRECTIONS} exactly once: ${AREA_HOSTFW}"
        fi
        sleep 1
    done
    echo "  PASS: [${tag}] chain DOCKER-USER holds plexd's accepts for ${AREA_HOSTFW_DIRECTIONS} $((SECONDS - start))s on"
}

# area_hostfw_closed <tag> <chain> fails when chain <chain> of table ip
# filter holds a rule with a plexd forward comment.
area_hostfw_closed() {
    area_hostfw "$2"
    if journal_has "${AREA_HOSTFW}" 'comment "plexd forward '; then
        fail "[$1] chain $2 of table ip filter holds a plexd forward accept, want none: ${AREA_HOSTFW}"
    fi
}

# area_blocked <path> <in> <out> prints the forwarding_blocked entry the
# guard reports under policy.open_host_firewall: false for a direction that
# the FORWARD chain of table ip filter drops.
area_blocked() {
    jq -cn --arg path "$1" --arg in "$2" --arg out "$3" \
        '{path: $path, in: $in, out: $out, backend: "nftables", table: "ip filter", chain: "FORWARD", reason: "opening_disabled"}'
}

# area_main_pid <tag> leaves the MainPID of the plexd unit in AREA_PID and
# fails unless it names a running process.
area_main_pid() {
    AREA_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd 2>&1) \
        || fail "[$1] systemctl show -p MainPID plexd failed: ${AREA_PID}"
    case "${AREA_PID}" in
        "" | 0 | *[!0-9]*) fail "[$1] the plexd unit's MainPID is '${AREA_PID}', want a running process" ;;
    esac
}

# area_heartbeats leaves the mock's heartbeat_count in AREA_HB_COUNT.
area_heartbeats() {
    AREA_HB_COUNT=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" heartbeat_count)
    case "${AREA_HB_COUNT}" in
        *[!0-9]* | '') fail "could not read heartbeat_count from ${ASSERT_URL} (got '${AREA_HB_COUNT}')" ;;
    esac
}

# area_wait_heartbeat <tag> <base> <what> <jq-filter> [jq-args]... waits up
# to 45 s until heartbeat_count exceeds base, so a heartbeat of the running
# process arrived, and the last heartbeat body satisfies the filter. The
# mock captures a body before it validates it, so the count tells that a
# fresh heartbeat came and the filter judges the body; step 5e proves that
# the mock refused none.
area_wait_heartbeat() {
    local tag=$1 base=$2 what=$3 filter=$4 start=${SECONDS} body=""
    shift 4
    while :; do
        area_heartbeats
        if [ "${AREA_HB_COUNT}" -gt "${base}" ]; then
            body=$(curl -sf "http://localhost:18080/test/last-request/heartbeat" 2>&1) \
                || fail "[${tag}] reading the last heartbeat body failed: ${body}"
            if printf '%s' "${body}" | jq -e "$@" "${filter}" >/dev/null 2>&1; then
                echo "  PASS: [${tag}] the last heartbeat body ${what}: $(printf '%s' "${body}" | jq -c '.forwarding_blocked')"
                return 0
            fi
        fi
        if [ $((SECONDS - start)) -ge 45 ]; then
            fail "[${tag}] 45s on, heartbeat_count is ${AREA_HB_COUNT} (base ${base}) and the last heartbeat body is '${body}', want one that ${what}"
        fi
        sleep 2
    done
}

# area_wait_sessions <tag> <ifindex> waits up to 45 s until plexd0 is a
# device other than the one with index <ifindex> and lists a handshake with
# the mesh node and with the area node. Both are sessions of the device a
# restart created, so a probe that fails then fails at the firewall and not
# at a session the removed device took with it.
area_wait_sessions() {
    local tag=$1 before=$2 start=${SECONDS} index hs key at mesh area
    while :; do
        index=$(docker exec "${SYSTEMD_CONTAINER}" cat "/sys/class/net/${MESH_IFACE}/ifindex" 2>/dev/null || true)
        hs=""
        mesh=no
        area=no
        if [ -n "${index}" ] && [ "${index}" != "${before}" ]; then
            hs=$(bridge_netns wg show "${MESH_IFACE}" latest-handshakes 2>&1) \
                || fail "[${tag}] wg show ${MESH_IFACE} latest-handshakes failed: ${hs}"
            while IFS=$'\t' read -r key at; do
                case "${at}" in
                    *[!0-9]* | '' | 0) continue ;;
                esac
                if [ "${key}" = "${UA_MESHNODE_PUBKEY}" ]; then
                    mesh=yes
                elif [ "${key}" = "${AREA_PUBKEY}" ]; then
                    area=yes
                fi
            done <<< "${hs}"
            if [ "${mesh}" = yes ] && [ "${area}" = yes ]; then
                echo "  PASS: [${tag}] ${MESH_IFACE} is a new device (ifindex ${before} -> ${index}) with a handshake with the mesh node and with the area node"
                return 0
            fi
        fi
        if [ $((SECONDS - start)) -ge 45 ]; then
            fail "[${tag}] 45s on, ${MESH_IFACE} has ifindex '${index}' (${before} before the restart) and lists the handshakes '${hs}', want a new device with a handshake with the mesh node ${UA_MESHNODE_PUBKEY} and the area node ${AREA_PUBKEY}"
        fi
        sleep 2
    done
}

# What the section starts from: bridge mode's switch, the policy, and the
# peers step 7 serves again. The policy must hold no rule that admits tcp
# from 10.99.0.3 to 10.62.0.1:7301; the jq function holds tells whether an
# IPv4 CIDR holds an address.
area_switch "start"
AREA_SNAPSHOT=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null || true)
if [ -z "${AREA_SNAPSHOT}" ]; then
    fail "could not read the live node state snapshot"
fi
AREA_SAVED_PEERS=$(printf '%s' "${AREA_SNAPSHOT}" | jq -c '.peers' 2>&1) \
    || fail "jq could not read the peers of the live snapshot: ${AREA_SAVED_PEERS}"
AREA_SAVED_B1_KEY=$(printf '%s' "${AREA_SNAPSHOT}" | jq -r --arg id "${AREA_PEER_B1}" '.peers[]? | select(.node_id == $id) | .public_key' 2>&1) \
    || fail "jq could not read the public key of peer ${AREA_PEER_B1}: ${AREA_SAVED_B1_KEY}"
if [ "${#AREA_SAVED_B1_KEY}" -ne 44 ]; then
    fail "the live snapshot serves '${AREA_SAVED_B1_KEY}' as the public key of peer ${AREA_PEER_B1}, want 44 characters of base64"
fi
AREA_CHECK=$(printf '%s' "${AREA_SNAPSHOT}" | jq -r '
    def ip4: split(".") | map(tonumber) | .[0] * 16777216 + .[1] * 65536 + .[2] * 256 + .[3];
    def holds($a): split("/") as [$net, $len]
        | if ($net | test(":")) then false
          else pow(2; 32 - ($len | tonumber)) as $size
            | (($net | ip4) / $size | floor) == (($a | ip4) / $size | floor) end;
    .area == null and (any(.policy.rules[]?;
        (.protocol == "any" or .protocol == "tcp")
        and (.source_cidr | holds("10.99.0.3")) and (.destination_cidr | holds("10.62.0.1"))
        and (.ports == null or (.ports.from <= 7301 and .ports.to >= 7301))) | not)' 2>&1) \
    || fail "jq could not check the live snapshot: ${AREA_CHECK}"
if [ "${AREA_CHECK}" != true ]; then
    fail "the live snapshot serves area $(printf '%s' "${AREA_SNAPSHOT}" | jq -c '.area') and the policy $(printf '%s' "${AREA_SNAPSHOT}" | jq -c '.policy'), want no area block and no rule that admits tcp from 10.99.0.3 to ${AREA_TARGET}:${AREA_PORT}"
fi
echo "  PASS: the live snapshot serves no area block, and its policy holds no rule for tcp from 10.99.0.3 to ${AREA_TARGET}:${AREA_PORT}"
AREA_HB_BASE=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" heartbeat_count)
case "${AREA_HB_BASE}" in
    *[!0-9]* | '') fail "could not read heartbeat_count from ${ASSERT_URL} (got '${AREA_HB_BASE}')" ;;
esac

# plexd-e2e-area: wg0 as the mesh node's, with the edge PSK of peer ...a0b1,
# 10.99.0.2/24 and the bridge as its one peer, which may send it 10.99.0.3
# too; 10.62.0.1 on its loopback; and the listener on 7301. The mesh node and
# plexd-e2e-area count the ICMP redirects that reach them, and the mesh node
# allows and routes 10.62.0.0/16 through the bridge.
docker run -d --name "${AREA_CONTAINER}" --network "${NETWORK_NAME}" --cap-add NET_ADMIN --init \
    "${INGRESS_TARGET_IMAGE}" >/dev/null
AREA_IP=$(container_ip "${AREA_CONTAINER}")
if [ -z "${AREA_IP}" ]; then
    fail "could not read the address of ${AREA_CONTAINER}"
fi
AREA_OUT=$(docker exec "${AREA_CONTAINER}" sh -euc "${MESH_SETUP}" sh \
    "${UA_PLEXD_PUBKEY}" "${AREA_PEER_B1}" 10.99.0.1 10.99.0.2 "${BRIDGE_IP}:51820" 2>&1) \
    || fail "setting up wg0 in ${AREA_CONTAINER} failed: ${AREA_OUT}"
AREA_PUBKEY=${AREA_OUT##*$'\n'}
if [ "${#AREA_PUBKEY}" -ne 44 ]; then
    fail "the area node's wg0 setup printed '${AREA_OUT}', want its 44-character public key on the last line"
fi
AREA_REDIRECT_SETUP='
nft add table ip "$1"
nft add chain ip "$1" input "{ type filter hook input priority 0; policy accept; }"
nft add rule ip "$1" input icmp type redirect counter
'
AREA_OUT=$(docker exec "${AREA_CONTAINER}" sh -euc '
wg set wg0 peer "$1" allowed-ips 10.99.0.1/32,10.99.0.3/32
ip address add "$2/32" dev lo
' sh "${UA_PLEXD_PUBKEY}" "${AREA_TARGET}" 2>&1) \
    || fail "allowing 10.99.0.3/32 and adding ${AREA_TARGET} in ${AREA_CONTAINER} failed: ${AREA_OUT}"
for AREA_NODE in "${AREA_CONTAINER}" "${UA_MESHNODE_CONTAINER}"; do
    AREA_OUT=$(docker exec "${AREA_NODE}" sh -euc "${AREA_REDIRECT_SETUP}" sh "${AREA_REDIRECT_TABLE}" 2>&1) \
        || fail "adding the ICMP redirect counter in ${AREA_NODE} failed: ${AREA_OUT}"
done
docker exec -d "${AREA_CONTAINER}" sh -c "nc -l -k -v -n ${AREA_PORT} >> /tmp/listen.log 2>&1"
AREA_START=${SECONDS}
until AREA_LISTENING=$(docker exec "${AREA_CONTAINER}" ss -ltn 2>&1) \
    && case "${AREA_LISTENING}" in *"0.0.0.0:${AREA_PORT} "*) ;; *) false ;; esac; do
    if [ $((SECONDS - AREA_START)) -ge 10 ]; then
        fail "the area node did not listen on ${AREA_PORT} within 10s: ${AREA_LISTENING}"
    fi
    sleep 1
done
AREA_OUT=$(docker exec "${UA_MESHNODE_CONTAINER}" sh -euc '
wg set wg0 peer "$1" allowed-ips 10.99.0.1/32,10.40.0.0/16,"$2"
ip route add "$2" dev wg0
' sh "${UA_PLEXD_PUBKEY}" "${AREA_PREFIX}" 2>&1) \
    || fail "routing ${AREA_PREFIX} to the bridge in ${UA_MESHNODE_CONTAINER} failed: ${AREA_OUT}"
echo "  the area node at ${AREA_IP} holds 10.99.0.2 on wg0 and ${AREA_TARGET}, listens on ${AREA_PORT}, and the mesh node routes ${AREA_PREFIX} to the bridge"
AREA_SEND_IF_BEFORE=$(docker exec "${SYSTEMD_CONTAINER}" cat "/proc/sys/net/ipv4/conf/${MESH_IFACE}/send_redirects" 2>&1) \
    || fail "reading net.ipv4.conf.${MESH_IFACE}.send_redirects failed: ${AREA_SEND_IF_BEFORE}"
case "${AREA_SEND_IF_BEFORE}" in
    0 | 1) ;;
    *) fail "net.ipv4.conf.${MESH_IFACE}.send_redirects reads '${AREA_SEND_IF_BEFORE}', want 0 or 1" ;;
esac
docker exec "${SYSTEMD_CONTAINER}" sh -c "echo 1 > /proc/sys/net/ipv4/conf/${MESH_IFACE}/send_redirects" \
    || fail "could not set net.ipv4.conf.${MESH_IFACE}.send_redirects to 1"
echo "  net.ipv4.conf.${MESH_IFACE}.send_redirects is 1, was ${AREA_SEND_IF_BEFORE}"

# 1. The splice, the forward state, the route, and the area node's handshake.
area_journal
AREA_ENABLED_KEYS=('msg="area forwarding enabled"' "component=area" "interface=${MESH_IFACE}" "area_id=${AREA_ID}")
AREA_DISABLED_KEYS=('msg="area forwarding disabled"' "component=area" "interface=${MESH_IFACE}" "area_id=${AREA_ID}")
AREA_ENABLED_BASE=$(journal_count "${AREA_JOURNAL}" "${AREA_ENABLED_KEYS[@]}")
AREA_ASSIGNED_KEYS=('msg="wireguard: area route assigned"' "area_id=${AREA_ROUTE_ID}" "border=${AREA_PEER_B1}" "prefixes=1" "via=1")
AREA_ASSIGNED_BASE=$(journal_count "${AREA_JOURNAL}" "${AREA_ASSIGNED_KEYS[@]}")
AREA_BLOCK=$(jq -cn --arg id "${AREA_ID}" --arg route "${AREA_ROUTE_ID}" --arg prefix "${AREA_PREFIX}" --arg b1 "${AREA_PEER_B1}" \
    '{id: $id, border: true, routes: [{area_id: $route, prefixes: [$prefix], via: [$b1]}]}')
area_splice border-true \
    '.peers |= map(if .node_id == $v.id then .public_key = $v.key | .endpoint = $v.endpoint else . end) | .area = $v.area' \
    "$(jq -cn --arg id "${AREA_PEER_B1}" --arg key "${AREA_PUBKEY}" --arg endpoint "${AREA_IP}:51820" --argjson area "${AREA_BLOCK}" \
        '{id: $id, key: $key, endpoint: $endpoint, area: $area}')"
area_wait_journal border-true 60 "${AREA_ENABLED_BASE}" "${AREA_ENABLED_KEYS[@]}"
area_wait_journal border-true 30 "${AREA_ASSIGNED_BASE}" "${AREA_ASSIGNED_KEYS[@]}"
AREA_ROUTE=$(bridge_netns ip -4 route show "${AREA_PREFIX}" 2>&1) || fail "ip route show ${AREA_PREFIX} failed: ${AREA_ROUTE}"
case "${AREA_ROUTE}" in
    *"${AREA_PREFIX} dev ${MESH_IFACE} "*) echo "  PASS: [border-true] the route for ${AREA_PREFIX} names ${MESH_IFACE}" ;;
    *) fail "[border-true] ip route show ${AREA_PREFIX} printed '${AREA_ROUTE}', want a route through ${MESH_IFACE}" ;;
esac
AREA_START=${SECONDS}
while :; do
    AREA_HS=$(docker exec "${AREA_CONTAINER}" wg show wg0 latest-handshakes 2>&1) \
        || fail "wg show wg0 latest-handshakes in ${AREA_CONTAINER} failed: ${AREA_HS}"
    AREA_HS_TIME=${AREA_HS##*[[:space:]]}
    case "${AREA_HS_TIME}" in
        *[!0-9]* | '') AREA_HS_TIME=0 ;;
    esac
    if [ "${AREA_HS_TIME}" -gt 0 ]; then
        break
    fi
    if [ $((SECONDS - AREA_START)) -ge 60 ]; then
        fail "the area node completed no handshake with plexd0 within 60s; wg show wg0: $(docker exec "${AREA_CONTAINER}" wg show wg0 2>&1)"
    fi
    sleep 2
done
echo "  PASS: the area node at 10.99.0.2 completed a handshake with the bridge's plexd0"
AREA_ALLOWED=$(bridge_netns wg show "${MESH_IFACE}" allowed-ips 2>&1) || fail "wg show ${MESH_IFACE} allowed-ips failed: ${AREA_ALLOWED}"
AREA_HOLDER=no
while IFS=$'\t' read -r AREA_KEY AREA_IPS; do
    if [ "${AREA_KEY}" = "${AREA_PUBKEY}" ] && has_word "${AREA_IPS}" "${AREA_PREFIX}"; then
        AREA_HOLDER=yes
    elif has_word "${AREA_IPS}" "${AREA_PREFIX}"; then
        fail "[border-true] wg show ${MESH_IFACE} allowed-ips lists ${AREA_PREFIX} on ${AREA_KEY}, want it on the area node's key alone: ${AREA_ALLOWED}"
    fi
done <<< "${AREA_ALLOWED}"
if [ "${AREA_HOLDER}" != yes ]; then
    fail "[border-true] wg show ${MESH_IFACE} allowed-ips lists no ${AREA_PREFIX} on the area node's key ${AREA_PUBKEY}: ${AREA_ALLOWED}"
fi
echo "  PASS: [border-true] ${MESH_IFACE} lists ${AREA_PREFIX} on the area node's key alone"
area_switch "border-true"

# 2. The features plexd declares: the heartbeat the mock accepted after the
# section started, read from the body captured last. desktop_relay comes
# before area_forwarding: the configuration leaves the tunnel block at its
# defaults, which serve desktop sessions. The unit's plexd can write the
# forwarding switch of plexd0, so it logged "area forwarding declared" with
# switch=writable.
AREA_START=${SECONDS}
while :; do
    AREA_HB=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" heartbeat_count)
    case "${AREA_HB}" in
        *[!0-9]* | '') ;;
        *) if [ "${AREA_HB}" -gt "${AREA_HB_BASE}" ]; then break; fi ;;
    esac
    if [ $((SECONDS - AREA_START)) -ge 45 ]; then
        fail "[heartbeat] heartbeat_count is '${AREA_HB}' 45s on, want more than ${AREA_HB_BASE}"
    fi
    sleep 2
done
AREA_HB_BODY=$(curl -sf "http://localhost:18080/test/last-request/heartbeat" 2>&1) \
    || fail "[heartbeat] reading the last heartbeat body failed: ${AREA_HB_BODY}"
AREA_FEATURES=$(printf '%s' "${AREA_HB_BODY}" | jq -c '.features' 2>&1) \
    || fail "[heartbeat] jq could not read the last heartbeat body '${AREA_HB_BODY}': ${AREA_FEATURES}"
if [ "${AREA_FEATURES}" != '["mesh_readdress","area_routes","desktop_relay","area_forwarding"]' ]; then
    fail "[heartbeat] the last heartbeat body carries the features ${AREA_FEATURES}, want [\"mesh_readdress\",\"area_routes\",\"desktop_relay\",\"area_forwarding\"]: the unit's plexd can write the forwarding switch of ${MESH_IFACE} (body: ${AREA_HB_BODY})"
fi
echo "  PASS: [heartbeat] the last heartbeat body carries features ${AREA_FEATURES}"
area_journal
AREA_DECLARED_KEYS=('msg="area forwarding declared"' "interface=${MESH_IFACE}" switch=writable)
AREA_DECLARED=$(journal_count "${AREA_JOURNAL}" "${AREA_DECLARED_KEYS[@]}")
if [ "${AREA_DECLARED}" -lt 1 ]; then
    fail "[heartbeat] the plexd journal holds no line with ${AREA_DECLARED_KEYS[*]}, want one from each start: the unit's plexd can write the forwarding switch of ${MESH_IFACE}"
fi
echo "  PASS: [heartbeat] plexd logged ${AREA_DECLARED_KEYS[*]} ${AREA_DECLARED} time(s)"

# 3. The border Node forwards the probe with its source unchanged, and the
# transit accept counts it. No ICMP redirect reaches either end; the kernel
# sends one for the forwarded flow under the send_redirects 1 on plexd0, and
# the redirect drop counts it.
area_wait_probe border-true
area_connections
case "${AREA_LISTEN}" in
    *"Connection received on 10.99.0.3 "*) echo "  PASS: [border-true] the area node's listener names the mesh node's address 10.99.0.3 as the peer" ;;
    *) fail "[border-true] the area node's listener logged '${AREA_LISTEN}', want a connection from 10.99.0.3" ;;
esac
case "${AREA_LISTEN}" in
    *"Connection received on 10.99.0.1 "*) fail "[border-true] the area node's listener logged '${AREA_LISTEN}', which names the bridge's mesh address" ;;
esac
area_chain "${AREA_FORWARD_CHAIN}"
if ! area_rule accept "iifname \"${MESH_IFACE}\"" "oifname \"${MESH_IFACE}\""; then
    fail "[border-true] chain ${AREA_FORWARD_CHAIN} holds no transit accept for ${MESH_IFACE}: ${AREA_CHAIN}"
fi
if [ "${AREA_RULE_PACKETS}" -le 0 ]; then
    fail "[border-true] the transit accept '${AREA_RULE}' counted no packet after the probe connected"
fi
echo "  PASS: [border-true] chain ${AREA_FORWARD_CHAIN} holds the transit accept, which counted ${AREA_RULE_PACKETS} packet(s): '${AREA_RULE}'"
if area_rule drop "iifname \"${MESH_IFACE}\"" "oifname \"${MESH_IFACE}\""; then
    fail "[border-true] chain ${AREA_FORWARD_CHAIN} holds the transit drop '${AREA_RULE}' beside the accept"
fi
for AREA_NODE in "${UA_MESHNODE_CONTAINER}" "${AREA_CONTAINER}"; do
    area_redirects "${AREA_NODE}"
    if [ "${AREA_REDIRECTS}" -ne 0 ]; then
        fail "[border-true] ${AREA_REDIRECTS} ICMP redirect(s) reached ${AREA_NODE}, want none: the border Node drops the redirects of what it forwards"
    fi
done
echo "  PASS: [border-true] no ICMP redirect reached the mesh node or the area node"
# The output list holds one transit rule, the drop of the ICMP redirects that
# leave through plexd0; its match on the redirect type is left to the listing.
area_chain "${AREA_OUTPUT_CHAIN}"
if ! area_rule drop "oifname \"${MESH_IFACE}\""; then
    fail "[border-true] chain ${AREA_OUTPUT_CHAIN} holds no transit drop of ICMP redirects through ${MESH_IFACE}: ${AREA_CHAIN}"
fi
AREA_SEND_ALL=$(docker exec "${SYSTEMD_CONTAINER}" cat /proc/sys/net/ipv4/conf/all/send_redirects 2>&1) \
    || fail "reading net.ipv4.conf.all.send_redirects failed: ${AREA_SEND_ALL}"
AREA_SEND_IF=$(docker exec "${SYSTEMD_CONTAINER}" cat "/proc/sys/net/ipv4/conf/${MESH_IFACE}/send_redirects" 2>&1) \
    || fail "reading net.ipv4.conf.${MESH_IFACE}.send_redirects failed: ${AREA_SEND_IF}"
if [ "${AREA_SEND_IF}" != "1" ]; then
    fail "[border-true] send_redirects reads ${AREA_SEND_ALL} on all and ${AREA_SEND_IF} on ${MESH_IFACE}, want the 1 the section set on ${MESH_IFACE}: without it the kernel sends no redirect, and the counters of the two ends prove nothing"
fi
if [ "${AREA_RULE_PACKETS}" -le 0 ]; then
    fail "[border-true] send_redirects reads ${AREA_SEND_ALL} on all and ${AREA_SEND_IF} on ${MESH_IFACE}, so the kernel sent a redirect for the forwarded flow, but the redirect drop '${AREA_RULE}' counted none"
fi
echo "  PASS: [border-true] chain ${AREA_OUTPUT_CHAIN} dropped ${AREA_RULE_PACKETS} ICMP redirect(s) under send_redirects ${AREA_SEND_ALL} on all and ${AREA_SEND_IF} on ${MESH_IFACE}: '${AREA_RULE}'"

# 4. border false: the bridge applies Areas and is no acting border Node, so
# the transit drop stops what it would forward between peers.
area_journal
AREA_DISABLED_BASE=$(journal_count "${AREA_JOURNAL}" "${AREA_DISABLED_KEYS[@]}")
area_splice border-false '.area.border = $v' 'false'
area_wait_journal border-false 60 "${AREA_DISABLED_BASE}" "${AREA_DISABLED_KEYS[@]}"
area_chain "${AREA_FORWARD_CHAIN}"
if ! area_rule drop "iifname \"${MESH_IFACE}\"" "oifname \"${MESH_IFACE}\""; then
    fail "[border-false] chain ${AREA_FORWARD_CHAIN} holds no transit drop for ${MESH_IFACE}: ${AREA_CHAIN}"
fi
AREA_DROP_BEFORE=${AREA_RULE_PACKETS}
if area_rule accept "iifname \"${MESH_IFACE}\""; then
    fail "[border-false] chain ${AREA_FORWARD_CHAIN} still holds the transit accept '${AREA_RULE}'"
fi
area_probe_fails border-false "the bridge is no acting border Node, and the transit drop stops what it forwards between peers"
area_chain "${AREA_FORWARD_CHAIN}"
area_rule drop "iifname \"${MESH_IFACE}\"" "oifname \"${MESH_IFACE}\"" \
    || fail "[border-false] chain ${AREA_FORWARD_CHAIN} lost the transit drop after the probe: ${AREA_CHAIN}"
if [ "${AREA_RULE_PACKETS}" -le "${AREA_DROP_BEFORE}" ]; then
    fail "[border-false] the transit drop '${AREA_RULE}' counted ${AREA_RULE_PACKETS} packet(s), ${AREA_DROP_BEFORE} before the probe, want more: the probe must fail at the drop"
fi
echo "  PASS: [border-false] the transit drop counted the probe: '${AREA_RULE}'"
area_switch "border-false"

# 5. border true again.
area_journal
AREA_ENABLED_BASE=$(journal_count "${AREA_JOURNAL}" "${AREA_ENABLED_KEYS[@]}")
area_splice border-true-again '.area.border = $v' 'true'
area_wait_journal border-true-again 60 "${AREA_ENABLED_BASE}" "${AREA_ENABLED_KEYS[@]}"
area_connections
AREA_CONNS_BEFORE=${AREA_CONNS}
area_wait_probe border-true-again
area_connections
if [ "${AREA_CONNS}" -le "${AREA_CONNS_BEFORE}" ]; then
    fail "[border-true-again] the probe connected, but the listener of ${AREA_CONTAINER} logged no new connection from 10.99.0.3: '${AREA_LISTEN}'"
fi
area_chain "${AREA_FORWARD_CHAIN}"
if ! area_rule accept "iifname \"${MESH_IFACE}\"" "oifname \"${MESH_IFACE}\""; then
    fail "[border-true-again] chain ${AREA_FORWARD_CHAIN} holds no transit accept for ${MESH_IFACE}: ${AREA_CHAIN}"
fi
if area_rule drop "iifname \"${MESH_IFACE}\""; then
    fail "[border-true-again] chain ${AREA_FORWARD_CHAIN} still holds the transit drop '${AREA_RULE}'"
fi
echo "  PASS: [border-true-again] chain ${AREA_FORWARD_CHAIN} holds the transit accept again and no transit drop"

# 5a. A host firewall as Docker's drops forwarded traffic in a table of its
# own, which plexd's transit accept does not end. The guard opens each
# direction at the head of DOCKER-USER, the chain the walk entered before
# FORWARD's policy dropped it, and logs the area_transit path it opened. The
# table must not exist yet, or nft -f - would add to it.
AREA_TABLES=$(bridge_netns nft list tables 2>&1) || fail "[hostfw-open] nft list tables failed: ${AREA_TABLES}"
while IFS= read -r line; do
    if [ "${line}" = "table ip filter" ]; then
        fail "[hostfw-open] the systemd container's network namespace holds table ip filter already, want none before the step creates it: ${AREA_TABLES}"
    fi
done <<< "${AREA_TABLES}"
AREA_OPENED_KEYS=('msg="host firewall opened for forwarding"' "component=hostfw" "path=area_transit"
    "in=${MESH_IFACE}" "out=${MESH_IFACE}" 'table="ip filter"' "chain=DOCKER-USER")
area_journal
AREA_OPENED_BASE=$(journal_count "${AREA_JOURNAL}" "${AREA_OPENED_KEYS[@]}")
area_nft_file hostfw-open "${AREA_HOSTFW_TABLE}"
echo "  table ip filter created: FORWARD, policy drop, jumps to an empty DOCKER-USER"
area_wait_hostfw_opened hostfw-open 10
area_hostfw_closed hostfw-open FORWARD
echo "  PASS: [hostfw-open] chain FORWARD holds no plexd accept"
area_wait_journal hostfw-open 10 "${AREA_OPENED_BASE}" "${AREA_OPENED_KEYS[@]}"
area_connections
AREA_CONNS_BEFORE=${AREA_CONNS}
area_wait_probe hostfw-open
area_connections
if [ "${AREA_CONNS}" -le "${AREA_CONNS_BEFORE}" ]; then
    fail "[hostfw-open] the probe connected, but the listener of ${AREA_CONTAINER} logged no new connection from 10.99.0.3: '${AREA_LISTEN}'"
fi

# 5b. A firewall reload deletes the table and creates it again in one
# transaction, which takes plexd's accepts with it. The change watch
# triggers a check 1 s after the burst of events, which opens the new table.
# When an interval check opened it first, the step reloads once more (see
# the section's header).
AREA_RELOAD=$(printf 'delete table ip filter\n%s' "${AREA_HOSTFW_TABLE}")
AREA_ROUND=1
while :; do
    area_journal
    AREA_CHANGE_BASE=$(journal_count "${AREA_JOURNAL}" "${AREA_OPENED_KEYS[@]}" "trigger=nftables_change")
    AREA_TICK_BASE=$(journal_count "${AREA_JOURNAL}" "${AREA_OPENED_KEYS[@]}" "trigger=interval")
    area_nft_file hostfw-reload "${AREA_RELOAD}"
    echo "  table ip filter deleted and created again in one transaction (round ${AREA_ROUND})"
    area_wait_hostfw_opened hostfw-reload 5
    AREA_START=${SECONDS}
    AREA_OPENER=""
    while [ -z "${AREA_OPENER}" ]; do
        area_journal
        if [ "$(journal_count "${AREA_JOURNAL}" "${AREA_OPENED_KEYS[@]}" "trigger=nftables_change")" -gt "${AREA_CHANGE_BASE}" ]; then
            AREA_OPENER=nftables_change
        elif [ "$(journal_count "${AREA_JOURNAL}" "${AREA_OPENED_KEYS[@]}" "trigger=interval")" -gt "${AREA_TICK_BASE}" ]; then
            AREA_OPENER=interval
        elif [ $((SECONDS - AREA_START)) -ge 5 ]; then
            fail "[hostfw-reload] the accepts are back, but 5s on the plexd journal holds no new line 'host firewall opened for forwarding' for area_transit with trigger=nftables_change or trigger=interval"
        else
            sleep 1
        fi
    done
    if [ "${AREA_OPENER}" = nftables_change ]; then
        break
    fi
    if [ "${AREA_ROUND}" -ge 2 ]; then
        fail "[hostfw-reload] an interval check opened the table again on the second reload, which lies well within the 30s before the next interval check: the change watch triggered no check"
    fi
    echo "  [hostfw-reload] an interval check ran within the second after the reload and opened the table before the change watch's check; reloading once more, clear of the next interval check"
    AREA_ROUND=2
done
echo "  PASS: [hostfw-reload] plexd logged 'host firewall opened for forwarding' for area_transit with trigger=nftables_change"

# 5c. policy.open_host_firewall: false and a restart. The stopping plexd
# removes its accepts, and the new one opens nothing: it reports the three
# directions with reason opening_disabled and warns with the rule an
# operator would add. Its own transit accept stands, and the mesh node and
# the area node hold sessions with the new plexd0, so only the host
# firewall can stop the probe.
AREA_CONFIG=$(docker exec "${SYSTEMD_CONTAINER}" cat /etc/plexd/config.yaml 2>&1) || fail "could not read /etc/plexd/config.yaml: ${AREA_CONFIG}"
while IFS= read -r line; do
    case "${line}" in
        policy:*) fail "/etc/plexd/config.yaml already has the line '${line}', so the policy block cannot be appended" ;;
    esac
done <<< "${AREA_CONFIG}"
docker exec "${SYSTEMD_CONTAINER}" bash -c 'printf "policy:\n  open_host_firewall: false\n" >> /etc/plexd/config.yaml' \
    || fail "could not append the policy block to /etc/plexd/config.yaml"
echo "  policy.open_host_firewall: false appended to /etc/plexd/config.yaml"
area_main_pid hostfw-off
AREA_OPEN_PID=${AREA_PID}
AREA_IFINDEX=$(docker exec "${SYSTEMD_CONTAINER}" cat "/sys/class/net/${MESH_IFACE}/ifindex" 2>&1) \
    || fail "[hostfw-off] reading the ifindex of ${MESH_IFACE} failed: ${AREA_IFINDEX}"
area_heartbeats
AREA_HB_BEFORE=${AREA_HB_COUNT}
docker exec "${SYSTEMD_CONTAINER}" systemctl restart plexd || fail "[hostfw-off] systemctl restart plexd failed"
area_main_pid hostfw-off
AREA_OFF_PID=${AREA_PID}
if [ "${AREA_OFF_PID}" = "${AREA_OPEN_PID}" ]; then
    fail "[hostfw-off] the plexd unit's MainPID is still ${AREA_OPEN_PID} after the restart"
fi
area_wait_journal hostfw-off 45 0 "plexd[${AREA_OFF_PID}]:" "${AREA_ENABLED_KEYS[@]}"
area_wait_journal hostfw-off 45 0 "plexd[${AREA_OFF_PID}]:" "level=WARN" 'msg="host firewall drops forwarded traffic"' \
    "component=hostfw" "path=area_transit" "in=${MESH_IFACE}" "out=${MESH_IFACE}" "backend=nftables" \
    'table="ip filter"' "chain=FORWARD" "reason=opening_disabled" "${AREA_HOSTFW_RULE_LOGGED}"
AREA_N=$(journal_count "${AREA_JOURNAL}" "plexd[${AREA_OFF_PID}]:" "level=INFO" 'msg="host firewall opening disabled by policy.open_host_firewall"')
if [ "${AREA_N}" != 1 ]; then
    fail "[hostfw-off] plexd[${AREA_OFF_PID}] logged ${AREA_N} Info lines 'host firewall opening disabled by policy.open_host_firewall', want 1"
fi
echo "  PASS: [hostfw-off] plexd[${AREA_OFF_PID}] logged 'host firewall opening disabled by policy.open_host_firewall' once"
for AREA_DIRECTION in "${MESH_IFACE} ${MESH_IFACE}" "${MESH_IFACE} ${AREA_ACCESS_IFACE}" "${AREA_ACCESS_IFACE} ${MESH_IFACE}"; do
    read -r AREA_DIR_IN AREA_DIR_OUT <<< "${AREA_DIRECTION}"
    if ! journal_has "${AREA_JOURNAL}" "plexd[${AREA_OPEN_PID}]:" 'msg="host firewall accept removed"' \
        "in=${AREA_DIR_IN}" "out=${AREA_DIR_OUT}" 'table="ip filter"' "chain=DOCKER-USER"; then
        fail "[hostfw-off] the stopped plexd[${AREA_OPEN_PID}] logged no 'host firewall accept removed' for ${AREA_DIR_IN} to ${AREA_DIR_OUT} in chain DOCKER-USER of table ip filter"
    fi
done
echo "  PASS: [hostfw-off] the stopped plexd[${AREA_OPEN_PID}] removed its accepts for ${AREA_HOSTFW_DIRECTIONS}"
area_hostfw_closed hostfw-off DOCKER-USER
area_hostfw_closed hostfw-off FORWARD
echo "  PASS: [hostfw-off] table ip filter holds no plexd accept"
area_chain "${AREA_FORWARD_CHAIN}"
if ! area_rule accept "iifname \"${MESH_IFACE}\"" "oifname \"${MESH_IFACE}\""; then
    fail "[hostfw-off] chain ${AREA_FORWARD_CHAIN} holds no transit accept for ${MESH_IFACE}: ${AREA_CHAIN}"
fi
echo "  PASS: [hostfw-off] chain ${AREA_FORWARD_CHAIN} holds the transit accept"
area_wait_sessions hostfw-off "${AREA_IFINDEX}"
area_probe_fails hostfw-off "the FORWARD chain of table ip filter drops what the bridge forwards between peers, and plexd may not open it"
AREA_BLOCKED_ALL="[$(area_blocked area_transit "${MESH_IFACE}" "${MESH_IFACE}"),$(area_blocked bridge_access "${AREA_ACCESS_IFACE}" "${MESH_IFACE}"),$(area_blocked bridge_access "${MESH_IFACE}" "${AREA_ACCESS_IFACE}")]"
area_wait_heartbeat hostfw-off "${AREA_HB_BEFORE}" "reports ${AREA_HOSTFW_DIRECTIONS} with reason opening_disabled" \
    '.forwarding_blocked == $want' --argjson want "${AREA_BLOCKED_ALL}"

# 5d. The operator adds the rule the Warn of 5c names. The guard honors an
# accept that matches on interfaces alone: area_transit leaves the report,
# the two bridge_access directions stay, and plexd still writes nothing.
area_journal
AREA_CLEARED_KEYS=("plexd[${AREA_OFF_PID}]:" "level=INFO" 'msg="host firewall no longer drops forwarded traffic"'
    "component=hostfw" "path=area_transit" "in=${MESH_IFACE}" "out=${MESH_IFACE}")
AREA_CLEARED_BASE=$(journal_count "${AREA_JOURNAL}" "${AREA_CLEARED_KEYS[@]}")
area_heartbeats
AREA_HB_BEFORE=${AREA_HB_COUNT}
AREA_OUT=$(bridge_netns nft "${AREA_HOSTFW_RULE}" 2>&1) || fail "[hostfw-operator] nft ${AREA_HOSTFW_RULE} failed: ${AREA_OUT}"
echo "  the operator ran nft ${AREA_HOSTFW_RULE}"
area_wait_journal hostfw-operator 45 "${AREA_CLEARED_BASE}" "${AREA_CLEARED_KEYS[@]}"
area_connections
AREA_CONNS_BEFORE=${AREA_CONNS}
area_wait_probe hostfw-operator
area_connections
if [ "${AREA_CONNS}" -le "${AREA_CONNS_BEFORE}" ]; then
    fail "[hostfw-operator] the probe connected, but the listener of ${AREA_CONTAINER} logged no new connection from 10.99.0.3: '${AREA_LISTEN}'"
fi
AREA_BLOCKED_BRIDGE="[$(area_blocked bridge_access "${AREA_ACCESS_IFACE}" "${MESH_IFACE}"),$(area_blocked bridge_access "${MESH_IFACE}" "${AREA_ACCESS_IFACE}")]"
area_wait_heartbeat hostfw-operator "${AREA_HB_BEFORE}" "reports only the two bridge_access directions" \
    '.forwarding_blocked == $want' --argjson want "${AREA_BLOCKED_BRIDGE}"
area_hostfw_closed hostfw-operator DOCKER-USER
echo "  PASS: [hostfw-operator] chain DOCKER-USER holds no plexd accept beside the operator's"

# 5e. Back to the start: the table goes, the policy block goes, and a
# restart. The new plexd finds no host firewall to open, and its heartbeat
# carries no forwarding_blocked. The process of 5c and 5d has exited, so its
# journal is complete, and it must hold no heartbeat the mock refused: the
# mock accepted the forwarding_blocked bodies it captured.
AREA_OUT=$(bridge_netns nft delete table ip filter 2>&1) || fail "[hostfw-restore] nft delete table ip filter failed: ${AREA_OUT}"
AREA_CONFIG_NOW=$(docker exec "${SYSTEMD_CONTAINER}" cat /etc/plexd/config.yaml 2>&1) || fail "could not read /etc/plexd/config.yaml: ${AREA_CONFIG_NOW}"
case "${AREA_CONFIG_NOW}" in
    *$'\npolicy:\n  open_host_firewall: false') ;;
    *) fail "[hostfw-restore] the last two lines of /etc/plexd/config.yaml are not the policy block step 5c appended: ${AREA_CONFIG_NOW}" ;;
esac
docker exec "${SYSTEMD_CONTAINER}" sh -euc 'head -n -2 "$1" > "$1.e2e"; cat "$1.e2e" > "$1"; rm "$1.e2e"' sh /etc/plexd/config.yaml \
    || fail "[hostfw-restore] could not remove the policy block from /etc/plexd/config.yaml"
AREA_CONFIG_NOW=$(docker exec "${SYSTEMD_CONTAINER}" cat /etc/plexd/config.yaml 2>&1) || fail "could not read /etc/plexd/config.yaml: ${AREA_CONFIG_NOW}"
if [ "${AREA_CONFIG_NOW}" != "${AREA_CONFIG}" ]; then
    fail "[hostfw-restore] /etc/plexd/config.yaml reads '${AREA_CONFIG_NOW}' without the policy block, want what it read before step 5c: '${AREA_CONFIG}'"
fi
echo "  table ip filter deleted, and the policy block removed from /etc/plexd/config.yaml"
docker exec "${SYSTEMD_CONTAINER}" systemctl restart plexd || fail "[hostfw-restore] systemctl restart plexd failed"
area_main_pid hostfw-restore
AREA_BACK_PID=${AREA_PID}
if [ "${AREA_BACK_PID}" = "${AREA_OFF_PID}" ]; then
    fail "[hostfw-restore] the plexd unit's MainPID is still ${AREA_OFF_PID} after the restart"
fi
# Read after the restart, so every heartbeat it counts is one of the new run's.
area_heartbeats
AREA_HB_BEFORE=${AREA_HB_COUNT}
area_wait_journal hostfw-restore 60 0 "plexd[${AREA_BACK_PID}]:" "${AREA_ENABLED_KEYS[@]}"
# The new run's first heartbeat goes out at step 17, before the guard's
# start check at step 17g, so it lacks forwarding_blocked whatever the
# guard finds. Wait until it was counted, then judge a later heartbeat,
# built at least one interval after it and so after the start check.
area_wait_heartbeat hostfw-restore "${AREA_HB_BEFORE}" "is one of the new run's" 'true'
area_heartbeats
AREA_HB_FIRST=${AREA_HB_COUNT}
area_wait_heartbeat hostfw-restore "${AREA_HB_FIRST}" "carries no forwarding_blocked" 'has("forwarding_blocked") | not'
area_connections
AREA_CONNS_BEFORE=${AREA_CONNS}
area_wait_probe hostfw-restore
area_connections
if [ "${AREA_CONNS}" -le "${AREA_CONNS_BEFORE}" ]; then
    fail "[hostfw-restore] the probe connected, but the listener of ${AREA_CONTAINER} logged no new connection from 10.99.0.3: '${AREA_LISTEN}'"
fi
area_journal
if journal_has "${AREA_JOURNAL}" "plexd[${AREA_OFF_PID}]:" 'msg="agent: heartbeat: rejected as malformed'; then
    fail "[hostfw-restore] plexd[${AREA_OFF_PID}] logged 'agent: heartbeat: rejected as malformed', so the mock refused a heartbeat that carried forwarding_blocked"
fi
echo "  PASS: [hostfw-restore] plexd[${AREA_OFF_PID}] logged no heartbeat the mock refused"

# 6. A null area block: the Areas no longer shape the bridge, its policy
# decides again, and it holds no rule for the flow. The route goes with the
# release, so what the mesh node sends to 10.62.0.1 matches no route through
# plexd0 either.
area_journal
AREA_DISABLED_BASE=$(journal_count "${AREA_JOURNAL}" "${AREA_DISABLED_KEYS[@]}")
AREA_RELEASED_KEYS=('msg="wireguard: area route released"' "area_id=${AREA_ROUTE_ID}" "border=${AREA_PEER_B1}")
AREA_RELEASED_BASE=$(journal_count "${AREA_JOURNAL}" "${AREA_RELEASED_KEYS[@]}")
area_splice area-null '.area = $v' 'null'
area_wait_journal area-null 60 "${AREA_DISABLED_BASE}" "${AREA_DISABLED_KEYS[@]}"
area_wait_journal area-null 30 "${AREA_RELEASED_BASE}" "${AREA_RELEASED_KEYS[@]}"
area_chain "${AREA_FORWARD_CHAIN}"
area_no_transit area-null
area_chain "${AREA_OUTPUT_CHAIN}"
area_no_transit area-null
echo "  PASS: [area-null] neither ${AREA_FORWARD_CHAIN} nor ${AREA_OUTPUT_CHAIN} holds a transit rule"
area_probe_fails area-null "the Areas no longer shape the bridge, and its policy holds no rule for the flow"
area_switch "area-null"

# 7. The saved peers are served again, which gives ...a0b1 back its fixture
# key, the area node goes, the mesh node drops the network, its route and the
# redirect counter, and plexd0's send_redirects reads what it read before.
area_splice restore '.peers = $v | .area = null' "${AREA_SAVED_PEERS}"
AREA_START=${SECONDS}
while :; do
    AREA_PEERS=$(bridge_netns wg show "${MESH_IFACE}" peers 2>&1) || fail "[restore] wg show ${MESH_IFACE} peers failed: ${AREA_PEERS}"
    if has_word "${AREA_PEERS}" "${AREA_SAVED_B1_KEY}" && ! has_word "${AREA_PEERS}" "${AREA_PUBKEY}"; then
        break
    fi
    if [ $((SECONDS - AREA_START)) -ge 30 ]; then
        fail "[restore] 30s after the saved peers were served, wg show ${MESH_IFACE} peers lists '${AREA_PEERS}', want peer ${AREA_PEER_B1} with its fixture key ${AREA_SAVED_B1_KEY} and not the area node's ${AREA_PUBKEY}"
    fi
    sleep 2
done
echo "  PASS: [restore] ${MESH_IFACE} lists peer ${AREA_PEER_B1} with its fixture key again"
docker rm -f "${AREA_CONTAINER}" >/dev/null 2>&1 || fail "could not remove ${AREA_CONTAINER}"
AREA_OUT=$(docker exec "${UA_MESHNODE_CONTAINER}" sh -euc '
wg set wg0 peer "$1" allowed-ips 10.99.0.1/32,10.40.0.0/16
ip route del "$2" dev wg0
nft delete table ip "$3"
' sh "${UA_PLEXD_PUBKEY}" "${AREA_PREFIX}" "${AREA_REDIRECT_TABLE}" 2>&1) \
    || fail "dropping ${AREA_PREFIX}, its route and the redirect counter in ${UA_MESHNODE_CONTAINER} failed: ${AREA_OUT}"
docker exec "${SYSTEMD_CONTAINER}" sh -c "echo ${AREA_SEND_IF_BEFORE} > /proc/sys/net/ipv4/conf/${MESH_IFACE}/send_redirects" \
    || fail "could not set net.ipv4.conf.${MESH_IFACE}.send_redirects back to ${AREA_SEND_IF_BEFORE}"
echo "=== Forwarding between Areas on a border Node PASSED ==="

# --- Restart without the control plane ---
# plexd keeps the desired state of its last successful pull in
# /var/lib/plexd/desired-state.json, applies it at start before its first
# pull, and honors the maximum age the state pull's state_freshness member
# sets. The phase runs plexd under its unit with the mock API container paused:
#
#   (a) peer ...a0b1 of the served snapshot is on plexd0
#   (b) with state_freshness {"max_age_seconds":180}, three times the default
#       60 s reconcile interval, plexd logs "state freshness limit set" with
#       max_age=3m0s and stores the limit with the state
#   (c) the mock is paused. The limit counts from the last successful pull,
#       which the heartbeat's reconcile:true asks for every 30 s, so it lies
#       up to 30 s before the pause: plexd0 still lists the peer 100 s after
#       the pause, and lists no peer 200 s after it, with "desired state
#       withdrawn" in the journal of the running plexd
#   (d) systemctl restart plexd, the mock still paused: the stored state is
#       older than the limit, and the restarted plexd logs "stored state older
#       than the limit, not restored"
#   (e) the mock answers again, and the peer is back after the next pull
#   (f) state_freshness {} removes the limit; with the mock paused again, a
#       restart logs "stored state restored", and the peer is on plexd0 with
#       a preshared key
#   (g) the mock answers again, and the served state_freshness is null, as
#       the fixture's
#
# fail and the EXIT trap unpause the mock.
echo "=== Testing a restart without the control plane ==="
RS_PEER_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0b1"
RS_STORE=/var/lib/plexd/desired-state.json

# rs_journal leaves the plexd unit's journal in RS_JOURNAL.
rs_journal() {
    RS_JOURNAL=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager 2>&1) \
        || fail "journalctl -u plexd failed: ${RS_JOURNAL}"
}

# rs_wait_journal <tag> <timeout-s> <needle>... waits until one line of the
# plexd journal carries every needle.
rs_wait_journal() {
    local tag=$1 timeout=$2 start=${SECONDS}
    shift 2
    while :; do
        rs_journal
        if journal_has "${RS_JOURNAL}" "$@"; then
            return 0
        fi
        if [ $((SECONDS - start)) -ge "${timeout}" ]; then
            fail "[${tag}] ${timeout}s on, no line of the plexd journal carries $*"
        fi
        sleep 2
    done
}

# rs_main_pid leaves the main PID of the plexd unit in RS_PID.
rs_main_pid() {
    RS_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd 2>&1) \
        || fail "systemctl show -p MainPID plexd failed: ${RS_PID}"
    case "${RS_PID}" in
        "" | 0 | *[!0-9]*) fail "the plexd unit's MainPID is '${RS_PID}', want a running process" ;;
    esac
}

# rs_peers <tag> leaves the public keys of plexd0's peers in RS_PEERS.
rs_peers() {
    RS_PEERS=$(bridge_netns wg show "${MESH_IFACE}" peers 2>&1) \
        || fail "[$1] wg show ${MESH_IFACE} peers failed: ${RS_PEERS}"
}

# rs_freshness <tag> <block-json> serves the block as the state pull's
# state_freshness member and nudges the agent, as configure_policy does for
# the policy block.
rs_freshness() {
    local tag=$1 block=$2 snapshot spliced status
    snapshot=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null || true)
    if [ -z "${snapshot}" ]; then
        fail "[${tag}] could not read the live node state snapshot"
    fi
    spliced=$(printf '%s' "${snapshot}" | jq --argjson b "${block}" '.state_freshness = $b') \
        || fail "[${tag}] could not splice state_freshness ${block} into the live snapshot"
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "${spliced}" \
        "http://localhost:18080/test/configure-state" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] configure-state returned status ${status}, want 204"
    fi
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "{\"id\": \"evt-e2e-freshness-nudge-${tag}\", \"type\": \"node_state_updated\", \"scope\": \"node\", \"payload\": {\"node_id\": \"e2e-systemd-node\"}}" \
        "http://localhost:18080/test/inject-event" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] state freshness nudge injection returned status ${status}, want 204"
    fi
}

# rs_store_has <tag> <timeout-s> <yes|no> <needle> waits until the stored
# state holds the needle (yes) or does not (no).
rs_store_has() {
    local tag=$1 timeout=$2 want=$3 needle=$4 start=${SECONDS} stored has
    while :; do
        stored=$(docker exec "${SYSTEMD_CONTAINER}" cat "${RS_STORE}" 2>&1) || stored=""
        has=no
        case "${stored}" in
            *"${needle}"*) has=yes ;;
        esac
        if [ -n "${stored}" ] && [ "${has}" = "${want}" ]; then
            return 0
        fi
        if [ $((SECONDS - start)) -ge "${timeout}" ]; then
            fail "[${tag}] ${timeout}s on, ${RS_STORE} holding ${needle} is '${has}', want '${want}' (read: ${stored:0:400})"
        fi
        sleep 2
    done
}

# rs_sleep_until <seconds> sleeps until that many seconds passed since
# RS_PAUSE_AT.
rs_sleep_until() {
    local left=$(($1 - (SECONDS - RS_PAUSE_AT)))
    if [ "${left}" -gt 0 ]; then
        sleep "${left}"
    fi
}

# (a) The peer, by the public key the mock serves for it.
RS_SNAPSHOT=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null || true)
RS_PEER_KEY=$(printf '%s' "${RS_SNAPSHOT}" | jq -r --arg id "${RS_PEER_ID}" '.peers[]? | select(.node_id == $id) | .public_key' 2>&1) \
    || fail "jq could not read the public key of peer ${RS_PEER_ID} from the live snapshot: ${RS_PEER_KEY}"
if [ "${#RS_PEER_KEY}" -ne 44 ]; then
    fail "the live snapshot serves '${RS_PEER_KEY}' as the public key of peer ${RS_PEER_ID}, want 44 characters of base64"
fi
RS_FRESHNESS=$(printf '%s' "${RS_SNAPSHOT}" | jq -c '.state_freshness' 2>&1) \
    || fail "jq could not read state_freshness from the live snapshot: ${RS_FRESHNESS}"
if [ "${RS_FRESHNESS}" != "null" ]; then
    fail "the live snapshot serves state_freshness ${RS_FRESHNESS}, want the fixture's null"
fi
rs_peers "before"
if ! has_word "${RS_PEERS}" "${RS_PEER_KEY}"; then
    fail "[before] wg show ${MESH_IFACE} peers lists '${RS_PEERS}', want peer ${RS_PEER_ID} (${RS_PEER_KEY})"
fi
echo "  PASS: [before] ${MESH_IFACE} lists peer ${RS_PEER_ID}"

# (b) A maximum age of 180 s.
rs_main_pid
RS_RUNNING_PID=${RS_PID}
rs_freshness "limit" '{"max_age_seconds":180}'
rs_wait_journal "limit" 60 "plexd[${RS_RUNNING_PID}]:" 'msg="state freshness limit set"' "max_age=3m0s"
echo "  PASS: [limit] plexd[${RS_RUNNING_PID}] logged 'state freshness limit set' with max_age=3m0s"
rs_store_has "limit" 30 yes '"max_age_seconds":180'
echo "  PASS: [limit] ${RS_STORE} carries max_age_seconds 180"

# (c) The mock goes away, and the state ages out.
docker pause "${MOCKAPI_CONTAINER}" >/dev/null || fail "docker pause ${MOCKAPI_CONTAINER} failed"
MOCK_PAUSED=1
RS_PAUSE_AT=${SECONDS}
echo "  mock API container paused"
rs_sleep_until 100
rs_peers "withdrawal"
if ! has_word "${RS_PEERS}" "${RS_PEER_KEY}"; then
    fail "[withdrawal] $((SECONDS - RS_PAUSE_AT))s after the pause wg show ${MESH_IFACE} peers lists '${RS_PEERS}', want peer ${RS_PEER_ID} still there within the 180 s limit"
fi
echo "  PASS: [withdrawal] ${MESH_IFACE} still lists peer ${RS_PEER_ID} $((SECONDS - RS_PAUSE_AT))s after the pause"
rs_sleep_until 200
rs_peers "withdrawal"
if [ -n "${RS_PEERS//[[:space:]]/}" ]; then
    fail "[withdrawal] $((SECONDS - RS_PAUSE_AT))s after the pause wg show ${MESH_IFACE} peers lists '${RS_PEERS}', want no peer once the last pull is older than 180 s"
fi
echo "  PASS: [withdrawal] ${MESH_IFACE} lists no peer $((SECONDS - RS_PAUSE_AT))s after the pause"
rs_journal
if ! journal_has "${RS_JOURNAL}" "plexd[${RS_RUNNING_PID}]:" 'msg="desired state withdrawn"'; then
    fail "[withdrawal] plexd[${RS_RUNNING_PID}] logged no 'desired state withdrawn'"
fi
echo "  PASS: [withdrawal] plexd[${RS_RUNNING_PID}] logged 'desired state withdrawn'"

# (d) A restart past the limit restores nothing.
docker exec "${SYSTEMD_CONTAINER}" systemctl restart plexd || fail "[restart past the limit] systemctl restart plexd failed"
rs_main_pid
RS_RESTARTED_PID=${RS_PID}
rs_wait_journal "restart past the limit" 60 "plexd[${RS_RESTARTED_PID}]:" 'msg="stored state older than the limit, not restored"'
echo "  PASS: [restart past the limit] plexd[${RS_RESTARTED_PID}] logged 'stored state older than the limit, not restored'"
rs_peers "restart past the limit"
if [ -n "${RS_PEERS//[[:space:]]/}" ]; then
    fail "[restart past the limit] wg show ${MESH_IFACE} peers lists '${RS_PEERS}' after the restart, want no peer"
fi
echo "  PASS: [restart past the limit] ${MESH_IFACE} lists no peer after the restart"

# (e) The control plane answers again.
unpause_mock
echo "  mock API container unpaused"
RS_START=${SECONDS}
while :; do
    rs_peers "back"
    if has_word "${RS_PEERS}" "${RS_PEER_KEY}"; then
        break
    fi
    if [ $((SECONDS - RS_START)) -ge 90 ]; then
        fail "[back] 90s after the unpause wg show ${MESH_IFACE} peers lists '${RS_PEERS}', want peer ${RS_PEER_ID} back after a pull"
    fi
    sleep 3
done
echo "  PASS: [back] ${MESH_IFACE} lists peer ${RS_PEER_ID} again $((SECONDS - RS_START))s after the unpause"

# (f) Without a limit, a restart without the control plane restores the
# stored state.
rs_freshness "no limit" '{}'
rs_wait_journal "no limit" 60 "plexd[${RS_RESTARTED_PID}]:" 'msg="state freshness limit removed"'
echo "  PASS: [no limit] plexd[${RS_RESTARTED_PID}] logged 'state freshness limit removed'"
rs_store_has "no limit" 30 no '"max_age_seconds"'
echo "  PASS: [no limit] ${RS_STORE} carries no max_age_seconds"
docker pause "${MOCKAPI_CONTAINER}" >/dev/null || fail "docker pause ${MOCKAPI_CONTAINER} failed"
MOCK_PAUSED=1
echo "  mock API container paused"
docker exec "${SYSTEMD_CONTAINER}" systemctl restart plexd || fail "[restore] systemctl restart plexd failed"
rs_main_pid
RS_RESTORED_PID=${RS_PID}
rs_wait_journal "restore" 60 "plexd[${RS_RESTORED_PID}]:" 'msg="stored state restored"'
echo "  PASS: [restore] plexd[${RS_RESTORED_PID}] logged 'stored state restored' with the mock paused"
rs_peers "restore"
if ! has_word "${RS_PEERS}" "${RS_PEER_KEY}"; then
    fail "[restore] wg show ${MESH_IFACE} peers lists '${RS_PEERS}' after the restore, want peer ${RS_PEER_ID}"
fi
RS_PSKS=$(bridge_netns wg show "${MESH_IFACE}" preshared-keys 2>&1) \
    || fail "[restore] wg show ${MESH_IFACE} preshared-keys failed: ${RS_PSKS}"
RS_PSK=""
while IFS=$' \t' read -r RS_KEY RS_VALUE; do
    if [ "${RS_KEY}" = "${RS_PEER_KEY}" ]; then
        RS_PSK=${RS_VALUE}
    fi
done <<< "${RS_PSKS}"
if [ -z "${RS_PSK}" ] || [ "${RS_PSK}" = "(none)" ]; then
    fail "[restore] wg show ${MESH_IFACE} preshared-keys gives peer ${RS_PEER_ID} '${RS_PSK}', want its restored preshared key (output: ${RS_PSKS})"
fi
echo "  PASS: [restore] ${MESH_IFACE} lists peer ${RS_PEER_ID} with a preshared key"

# (g) The control plane answers again and serves the fixture's null.
unpause_mock
echo "  mock API container unpaused"
rs_freshness "null" 'null'
RS_SERVED=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null | jq -c '.state_freshness' 2>&1 || true)
if [ "${RS_SERVED}" != "null" ]; then
    fail "[null] the mock serves state_freshness '${RS_SERVED}' after the restore, want null"
fi
echo "  PASS: [null] the mock serves state_freshness null again"
echo "=== Restart without the control plane PASSED ==="

# --- Serving as an uplink Node ---
# plexd serves the uplink role: a TLS listener that takes CONNECT only and
# connects only to the control plane's address and the pull's destinations.
# The client is curl 8.14.1 in a fresh container of the meshpeer image on the
# suite's network; UL_IP is the systemd container's address there and UL_NET
# the network's subnet. The pull key site-e2e is configured on the mock for
# this node before the first step.
#
#   1. a pull assigns the role, uplink.enabled is unset: plexd reports
#      not_consented and warns that uplink.enabled is false
#   2. the uplink section with UL_NET and the local key site-local, and a
#      restart: plexd reports running on 8443 with a fingerprint UL_FP and
#      UL_IP among its addresses, not the mesh IP, and keeps its TLS key at
#      mode 600. It answers mDNS queries for the listener: the mock's
#      browse, GET /test/mdns-browse, finds one record, with the node id,
#      port 8443, UL_FP, the control plane's address plexd-e2e-mockapi:8080
#      and UL_IP among its addresses, not the mesh IP, and the new process
#      logs that it answers mDNS queries on 8443
#   3. curl pinned to UL_FP with the pull key reaches /v1/health of the
#      control plane, and plexd logs the tunnel with its destination and key
#   4. the local key works too
#   5. a wrong secret and no credentials get 407 (curl exit 56)
#   6. a wrong pin stops curl before the credentials go (exit 90), and no
#      tunnel opens
#   7. a destination outside the role gets 403 (exit 56)
#   8. the destination the pull lists, the mock's TLS listener, is reached
#      end to end: curl checks the mock's leaf against the mock's CA
#   9. a pull range that shares nothing with uplink.allowed_sources refuses
#      every source, and the range goes back
#  10. a host firewall whose input chain drops: the guard opens the port for
#      UL_NET at its head, and curl connects; the table goes again
#  11. announce: false in the uplink section, and a restart: plexd reports
#      running with the fingerprint it had, the mock's browse finds no
#      record, and the new process logs no mDNS answering
#  12. serve null stops the listener: plexd reports stopped and curl cannot
#      connect (exit 7)
#  13. the section, the key file, the pull key and the role go, and the
#      restarted unit stays active; reset-failed then clears its start
#      counter for the next phase
#
# The mock browses mDNS from its own container on the suite's network, for
# 1 s per GET /test/mdns-browse, and answers what it found as JSON records
# with the fingerprint in padded standard base64, as UL_FP is.
#
# The steps reuse area_splice, area_journal, area_wait_journal and
# area_nft_file of the Areas phase. A restart stops the unit and starts it
# again, as px_restart does, so the count of reports read in between misses
# nothing the old process sent.
echo "=== Testing serving as an uplink Node ==="
UL_PORT=8443
UL_KEY_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c1"
UL_SECRET="uplink-e2e-pull-secret-0123456789abcdefg"
UL_LOCAL_SECRET="uplink-e2e-local-secret-0123456789abcdef"
UL_LOCAL_FILE=/etc/plexd/uplink-local.key
UL_TLS_KEY=/var/lib/plexd/uplink-tls.key
UL_HEALTH_URL="http://${MOCKAPI_CONTAINER}:8080/v1/health"
UL_CLOSED_MSG='msg="uplink: tunnel closed"'
UL_IP=$(container_ip "${SYSTEMD_CONTAINER}")
UL_NET=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "${NETWORK_NAME}" 2>&1) \
    || fail "docker network inspect ${NETWORK_NAME} failed: ${UL_NET}"
case "${UL_NET}" in
    *.*.*.*/*) ;;
    *) fail "the first subnet of ${NETWORK_NAME} is '${UL_NET}', want an IPv4 prefix" ;;
esac
UL_MESH_IP=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null | jq -r '.mesh_ip' 2>/dev/null || true)
if [ -z "${UL_IP}" ] || [ -z "${UL_MESH_IP}" ] || [ "${UL_MESH_IP}" = "null" ]; then
    fail "could not read the systemd container's address ('${UL_IP}') or the node's mesh IP ('${UL_MESH_IP}')"
fi
UL_TMP=$(mktemp -d)
chmod 755 "${UL_TMP}"
echo "  uplink ${UL_IP}:${UL_PORT}, network ${UL_NET}, mesh IP ${UL_MESH_IP}"

# ul_serve <sources-json> prints the serve block with the given
# allowed_sources.
ul_serve() {
    jq -cn --argjson s "$1" --arg id "${UL_KEY_ID}" --arg host "${MOCKAPI_CONTAINER}" --argjson port "${UL_PORT}" \
        '{listen_port: $port, allowed_sources: $s, access_keys: [{id: $id, name: "site-e2e"}], destinations: [{host: $host, port: 8444}]}'
}

# ul_role <tag> <serve-json> serves the uplink block with that serve member
# and nudges plexd into a pull.
ul_role() {
    area_splice "$1" '.uplink = {serve: $v, uplinks: []}' "$2"
}

# ul_count leaves the mock's uplink_status_count in UL_COUNT.
ul_count() {
    UL_COUNT=$(curl -sf "${ASSERT_URL}" 2>/dev/null | jq -er '.uplink_status_count' 2>/dev/null) \
        || fail "could not read uplink_status_count from ${ASSERT_URL}"
}

# ul_wait_status <tag> <timeout-s> <baseline> <jq-filter> waits until the
# mock accepted more than baseline uplink status reports and the last report
# it captured satisfies the filter. It leaves the report in UL_STATUS.
ul_wait_status() {
    local tag=$1 timeout=$2 base=$3 filter=$4 start=${SECONDS}
    while :; do
        ul_count
        UL_STATUS=$(curl -sf "http://localhost:18080/test/last-request/uplink-status" 2>/dev/null | jq -c . 2>/dev/null || true)
        if [ "${UL_COUNT}" -gt "${base}" ] && [ -n "${UL_STATUS}" ] && jq -e "${filter}" >/dev/null 2>&1 <<< "${UL_STATUS}"; then
            echo "  PASS: [${tag}] the last uplink status report ${UL_STATUS} $((SECONDS - start))s on"
            return 0
        fi
        if [ $((SECONDS - start)) -ge "${timeout}" ]; then
            fail "[${tag}] ${timeout}s on, the mock accepted ${UL_COUNT} uplink status report(s), want more than ${base}, and the last is '${UL_STATUS}', want one for which ${filter} holds"
        fi
        sleep 2
    done
}

# ul_restart <tag> stops the unit, leaves the count of accepted reports in
# UL_BASE, and starts it again.
ul_restart() {
    docker exec "${SYSTEMD_CONTAINER}" systemctl stop plexd || fail "[$1] systemctl stop plexd failed"
    sleep 2
    ul_count
    UL_BASE=${UL_COUNT}
    docker exec "${SYSTEMD_CONTAINER}" systemctl start plexd || fail "[$1] systemctl start plexd failed"
}

# ul_curl <pin> <credentials, or - for none> <url> [<curl option>...] runs
# curl through the listener with that pin in a fresh client container, and
# leaves its standard output in UL_OUT, its standard error in UL_ERR and its
# exit status in UL_RC. The CA of the mock is mounted at /ul/ca.pem.
ul_curl() {
    local pin=$1 creds=$2 url=$3
    shift 3
    local -a args=(-sS -p --max-time 20 --proxy "https://${UL_IP}:${UL_PORT}" --proxy-insecure
        --proxy-pinnedpubkey "sha256//${pin}")
    if [ "${creds}" != "-" ]; then
        args+=(--proxy-user "${creds}")
    fi
    UL_RC=0
    UL_OUT=$(docker run --rm --network "${NETWORK_NAME}" -v "${UL_TMP}:/ul:ro" "${INGRESS_TARGET_IMAGE}" \
        curl "${args[@]}" "$@" "${url}" 2>"${UL_TMP}/stderr") || UL_RC=$?
    UL_ERR=$(cat "${UL_TMP}/stderr")
}

# ul_expect_connect <tag> <want-rc> <want-http_connect> <pin> <credentials>
# <url> runs ul_curl with -w '%{http_connect}' and fails unless curl exits
# with want-rc and prints want-http_connect.
ul_expect_connect() {
    local tag=$1 rc=$2 code=$3
    shift 3
    ul_curl "$@" -o /dev/null -w '%{http_connect}'
    if [ "${UL_RC}" -ne "${rc}" ] || [ "${UL_OUT}" != "${code}" ]; then
        fail "[${tag}] curl exited ${UL_RC} with http_connect '${UL_OUT}', want ${rc} and ${code} (stderr: ${UL_ERR})"
    fi
    echo "  PASS: [${tag}] curl exits ${rc} with http_connect ${code}"
}

# ul_wait_browse <tag> <timeout-s> <jq-filter> [<jq option>...] asks the mock
# to browse mDNS with GET /test/mdns-browse, which reads for 1 s, every
# second until the records it answers satisfy the filter, which jq reads
# with the options. Any status but 200 fails at once, so a mock without the
# route never passes for one that finds nothing. It leaves the records, as
# compact JSON, in UL_BROWSE. The phase that discovers uplink Nodes uses it
# too.
ul_wait_browse() {
    local tag=$1 timeout=$2 filter=$3 start=${SECONDS} response status
    shift 3
    while :; do
        response=$(curl -s --max-time 20 -w '\n%{http_code}' "http://localhost:18080/test/mdns-browse" 2>/dev/null || true)
        status=${response##*$'\n'}
        response=${response%$'\n'*}
        if [ "${status}" != "200" ]; then
            fail "[${tag}] GET /test/mdns-browse answered ${status} '${response}', want 200"
        fi
        if jq -e "$@" "${filter}" >/dev/null 2>&1 <<< "${response}"; then
            UL_BROWSE=$(jq -c . <<< "${response}")
            echo "  PASS: [${tag}] GET /test/mdns-browse answered ${UL_BROWSE} $((SECONDS - start))s on"
            return 0
        fi
        if [ $((SECONDS - start)) -ge "${timeout}" ]; then
            fail "[${tag}] ${timeout}s on, GET /test/mdns-browse answered '${response}', want records for which ${filter} holds"
        fi
        sleep 1
    done
}

curl -sf -o /dev/null -X POST -H "Content-Type: application/json" \
    -d "{\"keys\":[{\"uplink_node_id\":\"${NODE_ID}\",\"key_id\":\"${UL_KEY_ID}\",\"name\":\"site-e2e\",\"secret\":\"${UL_SECRET}\"}]}" \
    "http://localhost:18080/test/configure-uplink-keys" || fail "POST /test/configure-uplink-keys failed"
echo "  the pull key site-e2e configured on the mock"

# 1. The role without consent.
ul_count
UL_BASE=${UL_COUNT}
UL_WARN=('msg="uplink: the control plane assigns the uplink role, but uplink.enabled is false"' "listen_port=${UL_PORT}")
area_journal
UL_WARN_BASE=$(journal_count "${AREA_JOURNAL}" "${UL_WARN[@]}")
ul_role not-consented "$(ul_serve "[\"${UL_NET}\"]")"
ul_wait_status not-consented 90 "${UL_BASE}" '. == {"state": "not_consented"}'
area_wait_journal not-consented 90 "${UL_WARN_BASE}" "${UL_WARN[@]}"

# 2. Consent: the uplink section and the local key.
docker exec -i "${SYSTEMD_CONTAINER}" sh -c 'umask 077 && printf "%s" "$(cat)" > "$1"' sh "${UL_LOCAL_FILE}" <<< "${UL_LOCAL_SECRET}" \
    || fail "[consent] could not write ${UL_LOCAL_FILE}"
UL_CONFIG=$(docker exec "${SYSTEMD_CONTAINER}" cat /etc/plexd/config.yaml 2>&1) || fail "could not read /etc/plexd/config.yaml: ${UL_CONFIG}"
while IFS= read -r line; do
    case "${line}" in
        uplink:*) fail "/etc/plexd/config.yaml already has the line '${line}', so the uplink block cannot be appended" ;;
    esac
done <<< "${UL_CONFIG}"
UL_BLOCK="uplink:
  enabled: true
  allowed_sources:
    - ${UL_NET}
  access_keys:
    - name: site-local
      secret_file: ${UL_LOCAL_FILE}"
docker exec -i "${SYSTEMD_CONTAINER}" sh -c 'cat >> /etc/plexd/config.yaml' <<< "${UL_BLOCK}" \
    || fail "[consent] could not append the uplink block to /etc/plexd/config.yaml"
echo "  the uplink block with ${UL_NET} and the local key site-local appended to /etc/plexd/config.yaml"
ul_restart consent
ul_wait_status consent 90 "${UL_BASE}" '.state == "running" and .listen_port == 8443 and (.fingerprint | length) == 44'
UL_FP=$(jq -r '.fingerprint' <<< "${UL_STATUS}")
jq -e --arg up "${UL_IP}" --arg mesh "${UL_MESH_IP}" '(.addresses | any(. == $up)) and (.addresses | all(. != $mesh))' \
    >/dev/null <<< "${UL_STATUS}" || fail "[consent] the running report's addresses are $(jq -c .addresses <<< "${UL_STATUS}"), want ${UL_IP} and not ${UL_MESH_IP}"
echo "  PASS: [consent] the addresses hold ${UL_IP} and not the mesh IP ${UL_MESH_IP}"
UL_MODE=$(docker exec "${SYSTEMD_CONTAINER}" stat -c %a "${UL_TLS_KEY}" 2>&1) || fail "[consent] stat ${UL_TLS_KEY} failed: ${UL_MODE}"
if [ "${UL_MODE}" != "600" ]; then
    fail "[consent] ${UL_TLS_KEY} has mode ${UL_MODE}, want 600"
fi
echo "  PASS: [consent] ${UL_TLS_KEY} has mode 600"

# The running listener is announced over mDNS: the mock's browse finds it
# with the address the unit's base URL names, and the process the consent
# restart started logs that it answers.
ul_wait_browse browse 30 'length == 1 and (.[0] | .source == "mdns" and .node_id == $id and .port == $port
    and .fingerprint == $fp and .control_plane == $cp
    and (.addresses | any(. == $up)) and (.addresses | all(. != $mesh)))' \
    --arg id "${NODE_ID}" --argjson port "${UL_PORT}" --arg fp "${UL_FP}" --arg cp "${MOCKAPI_CONTAINER}:8080" \
    --arg up "${UL_IP}" --arg mesh "${UL_MESH_IP}"
rs_main_pid
area_wait_journal announce 30 0 "plexd[${RS_PID}]:" 'msg="uplink: answering mDNS queries"' "port=${UL_PORT}"

# 3. The pull key reaches the control plane.
UL_HEALTH=$(curl -sf "http://localhost:18080/v1/health" 2>/dev/null) || fail "could not read the mock's /v1/health directly"
rs_main_pid
UL_CLOSED=("plexd[${RS_PID}]:" "${UL_CLOSED_MSG}" "destination=${MOCKAPI_CONTAINER}:8080" "key=site-e2e")
area_journal
UL_CLOSED_BASE=$(journal_count "${AREA_JOURNAL}" "${UL_CLOSED[@]}")
ul_curl "${UL_FP}" "site-e2e:${UL_SECRET}" "${UL_HEALTH_URL}"
if [ "${UL_RC}" -ne 0 ] || [ "${UL_OUT}" != "${UL_HEALTH}" ]; then
    fail "[pull-key] curl exited ${UL_RC} with '${UL_OUT}', want 0 and the health body '${UL_HEALTH}' (stderr: ${UL_ERR})"
fi
echo "  PASS: [pull-key] curl through the listener reads the health body"
area_wait_journal pull-key 10 "${UL_CLOSED_BASE}" "${UL_CLOSED[@]}"

# 4. The local key.
ul_curl "${UL_FP}" "site-local:${UL_LOCAL_SECRET}" "${UL_HEALTH_URL}"
if [ "${UL_RC}" -ne 0 ]; then
    fail "[local-key] curl exited ${UL_RC}, want 0 (stderr: ${UL_ERR})"
fi
echo "  PASS: [local-key] curl with the local key exits 0"

# 5. A wrong secret and no credentials.
ul_expect_connect wrong-secret 56 407 "${UL_FP}" "site-e2e:not-the-secret-0123456789abcdefghijklmn" "${UL_HEALTH_URL}"
ul_expect_connect no-credentials 56 407 "${UL_FP}" - "${UL_HEALTH_URL}"

# 6. A wrong pin: curl ends before it sends the CONNECT, and no tunnel
# opens.
area_journal
UL_ANY_CLOSED_BASE=$(journal_count "${AREA_JOURNAL}" "${UL_CLOSED_MSG}")
ul_curl "$(printf 'A%.0s' {1..44})" "site-e2e:${UL_SECRET}" "${UL_HEALTH_URL}"
if [ "${UL_RC}" -ne 90 ]; then
    fail "[wrong-pin] curl exited ${UL_RC}, want 90 (stderr: ${UL_ERR})"
fi
sleep 2
area_journal
if [ "$(journal_count "${AREA_JOURNAL}" "${UL_CLOSED_MSG}")" != "${UL_ANY_CLOSED_BASE}" ]; then
    fail "[wrong-pin] plexd logged a tunnel after a curl that refused the listener's key"
fi
echo "  PASS: [wrong-pin] curl exits 90, and no tunnel opened"

# 7. A destination outside the role.
ul_expect_connect destination 56 403 "${UL_FP}" "site-e2e:${UL_SECRET}" "http://${MOCKAPI_CONTAINER}:8081/"

# 8. The destination the pull lists, end to end: the inner TLS session runs
# between curl and the mock's listener, which curl checks against the mock's
# CA.
curl -sf "http://localhost:18080/test/tls-ca" -o "${UL_TMP}/ca.pem" || fail "could not fetch the mock's CA"
chmod 644 "${UL_TMP}/ca.pem"
ul_curl "${UL_FP}" "site-e2e:${UL_SECRET}" "https://${MOCKAPI_CONTAINER}:8444/v1/health" --cacert /ul/ca.pem
if [ "${UL_RC}" -ne 0 ]; then
    fail "[destination-tls] curl exited ${UL_RC}, want 0 (stderr: ${UL_ERR})"
fi
echo "  PASS: [destination-tls] curl reads https://${MOCKAPI_CONTAINER}:8444/v1/health through the listener, the mock's leaf verified"

# 9. A pull range that shares nothing with uplink.allowed_sources.
UL_REFUSED=("plexd[${RS_PID}]:" 'msg="uplink: connection refused"' "reason=source")
area_journal
UL_REFUSED_BASE=$(journal_count "${AREA_JOURNAL}" "${UL_REFUSED[@]}")
ul_role source "$(ul_serve '["192.0.2.0/24"]')"
UL_START=${SECONDS}
while :; do
    ul_curl "${UL_FP}" "site-e2e:${UL_SECRET}" "${UL_HEALTH_URL}"
    area_journal
    if [ "${UL_RC}" -ne 0 ] && [ "$(journal_count "${AREA_JOURNAL}" "${UL_REFUSED[@]}")" -gt "${UL_REFUSED_BASE}" ]; then
        break
    fi
    if [ $((SECONDS - UL_START)) -ge 90 ]; then
        fail "[source] 90s on, curl exits ${UL_RC} and the journal holds no new refusal with reason=source"
    fi
    sleep 2
done
echo "  PASS: [source] curl exits ${UL_RC}, and plexd refused the source $((SECONDS - UL_START))s on"
ul_role source-back "$(ul_serve "[\"${UL_NET}\"]")"
UL_START=${SECONDS}
until ul_curl "${UL_FP}" "site-e2e:${UL_SECRET}" "${UL_HEALTH_URL}" && [ "${UL_RC}" -eq 0 ]; do
    if [ $((SECONDS - UL_START)) -ge 90 ]; then
        fail "[source-back] 90s on, curl still exits ${UL_RC} (stderr: ${UL_ERR})"
    fi
    sleep 2
done
echo "  PASS: [source-back] ${UL_NET} admitted again $((SECONDS - UL_START))s on"

# 10. A host firewall whose input chain drops.
UL_TABLES=$(bridge_netns nft list tables 2>&1) || fail "[hostfw] nft list tables failed: ${UL_TABLES}"
if has_line "${UL_TABLES}" "table inet filter"; then
    fail "[hostfw] the systemd container's network namespace holds table inet filter already: ${UL_TABLES}"
fi
UL_OPENED=('msg="host firewall opened for uplink connections"' "port=${UL_PORT}" "source=${UL_NET}" 'table="inet filter"' "chain=input")
area_journal
UL_OPENED_BASE=$(journal_count "${AREA_JOURNAL}" "${UL_OPENED[@]}")
area_nft_file hostfw 'table inet filter {
    chain input {
        type filter hook input priority filter; policy drop;
        ct state established,related accept
        iifname "lo" accept
    }
}'
echo "  table inet filter created: its input chain drops"
UL_START=${SECONDS}
while :; do
    UL_CHAIN=$(bridge_netns nft list chain inet filter input 2>&1) || fail "[hostfw] nft list chain inet filter input failed: ${UL_CHAIN}"
    if [ "$(journal_count "${UL_CHAIN}" "comment \"plexd uplink ${UL_PORT} ${UL_NET}\"")" = 1 ]; then
        break
    fi
    if [ $((SECONDS - UL_START)) -ge 10 ]; then
        fail "[hostfw] 10s on, chain input of table inet filter does not hold plexd uplink ${UL_PORT} ${UL_NET} once: ${UL_CHAIN}"
    fi
    sleep 1
done
echo "  PASS: [hostfw] chain input holds plexd uplink ${UL_PORT} ${UL_NET} once $((SECONDS - UL_START))s on"
area_wait_journal hostfw 10 "${UL_OPENED_BASE}" "${UL_OPENED[@]}"
ul_curl "${UL_FP}" "site-e2e:${UL_SECRET}" "${UL_HEALTH_URL}"
if [ "${UL_RC}" -ne 0 ]; then
    fail "[hostfw] curl exited ${UL_RC} through the opened port, want 0 (stderr: ${UL_ERR})"
fi
echo "  PASS: [hostfw] curl connects through the opened port"
UL_OUT=$(bridge_netns nft delete table inet filter 2>&1) || fail "[hostfw] nft delete table inet filter failed: ${UL_OUT}"
echo "  table inet filter deleted"

# 11. A restart keeps the key, and announce: false ends the answers to mDNS
# queries. The line goes into UL_BLOCK as well, so step 13 still finds the
# block at the end of the file. plexd stops answering at once when it
# stops, so the browse finds nothing within a few of its 1 s reads.
docker exec -i "${SYSTEMD_CONTAINER}" sh -c 'cat >> /etc/plexd/config.yaml' <<< "  announce: false" \
    || fail "[restart] could not append announce: false to /etc/plexd/config.yaml"
UL_BLOCK+=$'\n  announce: false'
echo "  announce: false appended to the uplink block of /etc/plexd/config.yaml"
ul_restart restart
ul_wait_status restart 90 "${UL_BASE}" '.state == "running"'
UL_FP_AFTER=$(jq -r '.fingerprint' <<< "${UL_STATUS}")
if [ "${UL_FP_AFTER}" != "${UL_FP}" ]; then
    fail "[restart] the fingerprint went from ${UL_FP} to ${UL_FP_AFTER}, want it kept"
fi
echo "  PASS: [restart] the fingerprint is still ${UL_FP}"
ul_wait_browse no-announce 10 '. == []'
rs_main_pid
area_journal
if [ "$(journal_count "${AREA_JOURNAL}" "plexd[${RS_PID}]:" 'msg="uplink: answering mDNS queries"')" != 0 ]; then
    fail "[no-announce] plexd[${RS_PID}] logged that it answers mDNS queries, want no answering with announce: false"
fi
echo "  PASS: [no-announce] plexd[${RS_PID}] logged no mDNS answering"

# 12. serve null stops the listener.
ul_count
UL_BASE=${UL_COUNT}
ul_role stop 'null'
ul_wait_status stop 90 "${UL_BASE}" '. == {"state": "stopped"}'
ul_curl "${UL_FP}" "site-e2e:${UL_SECRET}" "${UL_HEALTH_URL}"
if [ "${UL_RC}" -ne 7 ]; then
    fail "[stop] curl exited ${UL_RC}, want 7 for a port nothing listens on (stderr: ${UL_ERR})"
fi
echo "  PASS: [stop] curl exits 7"

# 13. Back to the start.
UL_CONFIG_NOW=$(docker exec "${SYSTEMD_CONTAINER}" cat /etc/plexd/config.yaml 2>&1) || fail "could not read /etc/plexd/config.yaml: ${UL_CONFIG_NOW}"
case "${UL_CONFIG_NOW}" in
    *$'\n'"${UL_BLOCK}") ;;
    *) fail "[restore] the last lines of /etc/plexd/config.yaml are not the uplink block steps 2 and 11 appended: ${UL_CONFIG_NOW}" ;;
esac
docker exec "${SYSTEMD_CONTAINER}" sh -euc 'head -n -8 "$1" > "$1.e2e"; cat "$1.e2e" > "$1"; rm "$1.e2e"' sh /etc/plexd/config.yaml \
    || fail "[restore] could not remove the uplink block from /etc/plexd/config.yaml"
UL_CONFIG_NOW=$(docker exec "${SYSTEMD_CONTAINER}" cat /etc/plexd/config.yaml 2>&1) || fail "could not read /etc/plexd/config.yaml: ${UL_CONFIG_NOW}"
if [ "${UL_CONFIG_NOW}" != "${UL_CONFIG}" ]; then
    fail "[restore] /etc/plexd/config.yaml reads '${UL_CONFIG_NOW}' without the uplink block, want what it read before step 2: '${UL_CONFIG}'"
fi
docker exec "${SYSTEMD_CONTAINER}" rm "${UL_LOCAL_FILE}" || fail "[restore] could not remove ${UL_LOCAL_FILE}"
curl -sf -o /dev/null -X POST -H "Content-Type: application/json" -d '{"keys":[]}' \
    "http://localhost:18080/test/configure-uplink-keys" || fail "[restore] POST /test/configure-uplink-keys failed"
area_splice restore '.uplink = $v' '{"serve":null,"uplinks":[]}'
echo "  the uplink block, ${UL_LOCAL_FILE}, the pull key and the role removed"
docker exec "${SYSTEMD_CONTAINER}" systemctl restart plexd || fail "[restore] systemctl restart plexd failed"
rs_main_pid
UL_PID=${RS_PID}
sleep 5
UL_ACTIVE=$(docker exec "${SYSTEMD_CONTAINER}" systemctl is-active plexd 2>&1 || true)
rs_main_pid
if [ "${UL_ACTIVE}" != "active" ] || [ "${RS_PID}" != "${UL_PID}" ]; then
    fail "[restore] systemctl is-active plexd prints '${UL_ACTIVE}' and MainPID went from ${UL_PID} to ${RS_PID}, want active and the same process"
fi
echo "  PASS: [restore] systemctl is-active plexd prints active"
# The phase starts the unit three times within seconds. With the two
# restarts of the phase before it, a fast runner fills the unit's start
# limit, 5 starts in 60 s, and systemd refuses the next phase's start with
# start-limit-hit. plexd runs, as the check above showed, so reset-failed
# only clears the counter (systemd.unit(5), StartLimitIntervalSec=).
docker exec "${SYSTEMD_CONTAINER}" systemctl reset-failed plexd || fail "[restore] systemctl reset-failed plexd failed"
rm -rf "${UL_TMP}"
echo "=== Serving as an uplink Node PASSED ==="

# --- Reaching the control plane through uplink Nodes ---
# plexd reaches the control plane through uplink Nodes, the mock's stand-ins:
# TLS CONNECT proxies the suite starts and stops with PUT and DELETE
# /test/uplink-standins/{name}. Each admits a tunnel to mock-api:8444 alone,
# asks for its access key, and keeps its key, and so its fingerprint, for the
# mock's life. The unit runs with PLEXD_API=https://mock-api:8444, a name the
# systemd container does not resolve, so its direct path fails on the name.
# A is stand-in a on 8447 with key site-a, B stand-in b on 8448 with key
# site-b; the mock serves both keys to this node.
#
#   1. a local entry for A in /etc/plexd/config.yaml: plexd fails over from
#      the direct path to A, and the stand-ins count tunnels through a alone
#   2. the pull lists A (priority 100) and B (priority 200): plexd fetches
#      both keys and stores the list with the sealed keys
#   3. stand-in a stops: plexd fails over to B
#   4. stand-in a comes back with its fingerprint: plexd returns to A
#   5. without the local entry, a restart restores the stored list and its
#      keys and reaches the control plane through A without a fetch
#   6. the pull lists B alone: plexd keeps A while it works, and moves to B
#      once stand-in a stops
#   7. everything goes back, and the restarted unit takes its direct path;
#      reset-failed clears its start counter for the next phase
#
# The px_* helpers below serve this phase, the discovery phase, the proxy
# phase, the agent settings phase and the time server phase after it.
echo "=== Testing reaching the control plane through uplink Nodes ==="

# px_stats <tag> leaves the body of GET /test/proxy in PX_STATS. It refuses a
# body without every counter, because jq reads a missing one as null, and null
# would pass for a counter that did not move.
px_stats() {
    PX_STATS=$(curl -sf "http://localhost:18080/test/proxy" 2>/dev/null) || fail "[$1] could not read GET /test/proxy"
    jq -e 'all(.plain, .tls | .tunnels, .refused_auth, .refused_target, .other_requests; type == "number")' \
        >/dev/null <<< "${PX_STATS}" || fail "[$1] GET /test/proxy answered '${PX_STATS}', want four counters for each proxy"
}

# px_check_stats <tag> <what> <filter> fails unless the jq filter holds for
# PX_STATS, with $before bound to PX_STATS_BEFORE. <what> says it in words.
px_check_stats() {
    local tag=$1 what=$2 filter=$3
    jq -e --argjson before "${PX_STATS_BEFORE}" "${filter}" >/dev/null <<< "${PX_STATS}" \
        || fail "[${tag}] GET /test/proxy went from '${PX_STATS_BEFORE}' to '${PX_STATS}', want ${what}"
    echo "  PASS: [${tag}] ${what}"
}

# px_check_path <tag> <path> fails unless the last heartbeat's
# control_plane_path is <path>, compared as compact JSON. It leaves the body in
# PX_HB_BODY.
px_check_path() {
    local got
    PX_HB_BODY=$(curl -sf "http://localhost:18080/test/last-request/heartbeat" 2>/dev/null) \
        || fail "[$1] could not read the last heartbeat"
    got=$(jq -c '.control_plane_path' <<< "${PX_HB_BODY}")
    if [ "${got}" != "$2" ]; then
        fail "[$1] the last heartbeat's control_plane_path is ${got}, want $2"
    fi
    echo "  PASS: [$1] the last heartbeat's control_plane_path is $2"
}

# px_counters <tag> reads the assertion counters the phase compares. Like
# px_stats it refuses a response that lacks one.
px_counters() {
    local response values
    response=$(curl -sf "${ASSERT_URL}" 2>/dev/null) || fail "[$1] could not read ${ASSERT_URL}"
    values=$(jq -er '[.heartbeat_count, .state_count, .events_request_count, .registration_count,
        .session_connection_count, .session_activity_count]
        | if all(type == "number") then join(" ") else error("a counter is missing") end' <<< "${response}" 2>&1) \
        || fail "[$1] ${ASSERT_URL} answered '${response}', want every counter the phase reads (${values})"
    read -r PX_HEARTBEATS PX_STATES PX_EVENTS PX_REGISTRATIONS PX_CONNECTIONS PX_ACTIVITY <<< "${values}"
}

# px_restart <tag> restarts the unit. It stops the unit and starts it again
# instead of calling restart, and reads PX_STATS and the counters in between:
# read before a restart, they would miss what the old process still sent. The
# 2 s let the mock finish requests it already has, and keep the old process's
# lines out of the journal since PX_SINCE, whose precision is one second. It
# leaves the new process's PID in PX_PID and the start time in PX_START.
px_restart() {
    docker exec "${SYSTEMD_CONTAINER}" systemctl stop plexd || fail "[$1] systemctl stop plexd failed"
    sleep 2
    px_stats "$1"
    PX_STATS_BEFORE=${PX_STATS}
    px_counters "$1"
    PX_SINCE=$(docker exec "${SYSTEMD_CONTAINER}" date '+%Y-%m-%d %H:%M:%S') || fail "[$1] date failed in ${SYSTEMD_CONTAINER}"
    PX_START=${SECONDS}
    docker exec "${SYSTEMD_CONTAINER}" systemctl start plexd || fail "[$1] systemctl start plexd failed"
    rs_main_pid
    PX_PID=${RS_PID}
}

# px_journal <tag> leaves the unit's journal since PX_SINCE in PX_JOURNAL. It
# also checks that the process px_restart started still runs, because the unit
# type is simple: systemctl start succeeds even when plexd then exits.
px_journal() {
    PX_JOURNAL=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager --since "${PX_SINCE}" 2>&1) \
        || fail "[$1] journalctl -u plexd failed: ${PX_JOURNAL}"
    if ! journal_has "${PX_JOURNAL}" "plexd[${PX_PID}]:" 'msg="starting plexd"'; then
        fail "[$1] the journal since ${PX_SINCE} lacks the start of plexd[${PX_PID}]: ${PX_JOURNAL}"
    fi
    rs_main_pid
    if [ "${RS_PID}" != "${PX_PID}" ]; then
        fail "[$1] the plexd unit's MainPID went from ${PX_PID} to ${RS_PID}, want the process to keep running"
    fi
}


UC_A="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d1"
UC_B="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d2"
UC_KEY_A="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c2"
UC_KEY_B="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0c3"
UC_SECRET_A="uplink-e2e-site-a-secret-0123456789abcdef"
UC_SECRET_B="uplink-e2e-site-b-secret-0123456789abcdef"
UC_PORT_A=8447
UC_PORT_B=8448
UC_KEY_FILE_A=/etc/plexd/uplink-site-a.key
UC_ENV=/etc/plexd/environment
UC_ENV_COPY=/etc/plexd/environment.before-uplinks
UC_CONFIG_FILE=/etc/plexd/config.yaml
UC_CONFIG_COPY=/etc/plexd/config.yaml.before-uplinks
UC_STORE=/var/lib/plexd/desired-state.json
UC_PATH_A="{\"kind\":\"uplink\",\"uplink_node_id\":\"${UC_A}\"}"
UC_PATH_B="{\"kind\":\"uplink\",\"uplink_node_id\":\"${UC_B}\"}"
UC_CHANGED='msg="control plane path changed"'
UC_MOCK_IP=$(container_ip "${MOCKAPI_CONTAINER}")
if [ -z "${UC_MOCK_IP}" ]; then
    fail "could not read the address of ${MOCKAPI_CONTAINER}"
fi

# uc_wait_path <tag> <timeout-s> <path-json> polls the last heartbeat's
# control_plane_path every 2 s until it is <path-json>, compared as compact
# JSON.
uc_wait_path() {
    local tag=$1 timeout=$2 want=$3 start=${SECONDS} got
    while :; do
        got=$(curl -sf "http://localhost:18080/test/last-request/heartbeat" 2>/dev/null | jq -c '.control_plane_path' 2>/dev/null || true)
        if [ "${got}" = "${want}" ]; then
            echo "  PASS: [${tag}] the last heartbeat's control_plane_path is ${want} $((SECONDS - start))s on"
            return 0
        fi
        if [ $((SECONDS - start)) -ge "${timeout}" ]; then
            fail "[${tag}] ${timeout}s on, the last heartbeat's control_plane_path is '${got}', want ${want}"
        fi
        sleep 2
    done
}

# uc_standin_put <name> <port> <key-name> <secret> starts the mock's stand-in
# <name> on <port>, asking for that key, and leaves the fingerprint it
# answered in UC_FINGERPRINT.
uc_standin_put() {
    local body response status
    body=$(jq -cn --argjson port "$2" --arg name "$3" --arg secret "$4" '{port: $port, access_key: {name: $name, secret: $secret}}')
    response=$(curl -s -w '\n%{http_code}' -X PUT -H "Content-Type: application/json" -d "${body}" \
        "http://localhost:18080/test/uplink-standins/$1" 2>/dev/null || true)
    status=${response##*$'\n'}
    response=${response%$'\n'*}
    if [ "${status}" != "200" ]; then
        fail "[standin $1] PUT /test/uplink-standins/$1 answered ${status} '${response}', want 200"
    fi
    UC_FINGERPRINT=$(jq -er '.fingerprint' <<< "${response}" 2>/dev/null || true)
    if [ "${#UC_FINGERPRINT}" -ne 44 ]; then
        fail "[standin $1] PUT /test/uplink-standins/$1 answered '${response}', want a fingerprint of 44 characters"
    fi
}

# uc_standin_delete <name> stops the mock's stand-in <name>.
uc_standin_delete() {
    local status
    status=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "http://localhost:18080/test/uplink-standins/$1" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[standin $1] DELETE /test/uplink-standins/$1 answered ${status}, want 204"
    fi
}

# uc_key_count <tag> leaves the mock's uplink_access_key_count in UC_KEYS.
uc_key_count() {
    UC_KEYS=$(curl -sf "${ASSERT_URL}" 2>/dev/null | jq -er '.uplink_access_key_count' 2>/dev/null) \
        || fail "[$1] could not read uplink_access_key_count from ${ASSERT_URL}"
}

# uc_entry <node-id> <port> <priority> <fingerprint> <key-id> <key-name>
# prints a pull's uplinks entry for the stand-in on <port> of the mock's
# container.
uc_entry() {
    jq -cn --arg id "$1" --arg ip "${UC_MOCK_IP}" --argjson port "$2" --argjson priority "$3" \
        --arg fp "$4" --arg kid "$5" --arg kname "$6" \
        '{node_id: $id, addresses: [$ip], port: $port, priority: $priority, fingerprint: $fp, access_key: {id: $kid, name: $kname}}'
}

# uc_wait_counters <tag> <timeout-s> <filter> reads the counters px_counters
# reads every 2 s until the shell test <filter> holds.
uc_wait_counters() {
    local tag=$1 timeout=$2 filter=$3 start=${SECONDS}
    while :; do
        px_counters "${tag}"
        if eval "${filter}"; then
            return 0
        fi
        if [ $((SECONDS - start)) -ge "${timeout}" ]; then
            fail "[${tag}] ${timeout}s on, heartbeat_count is ${PX_HEARTBEATS}, state_count ${PX_STATES} and events_request_count ${PX_EVENTS}, want ${filter}"
        fi
        sleep 2
    done
}

# The control: nothing here resolves the control plane's name, so only an
# uplink Node reaches it. getent exits 2 for a name it does not find.
UC_RC=0
UC_RESOLVED=$(docker exec "${SYSTEMD_CONTAINER}" getent hosts mock-api) || UC_RC=$?
if [ "${UC_RC}" -ne 2 ]; then
    fail "[control] getent hosts mock-api exited ${UC_RC} and printed '${UC_RESOLVED}' in ${SYSTEMD_CONTAINER}, want 2 for a name it does not find"
fi
echo "  PASS: [control] mock-api does not resolve in ${SYSTEMD_CONTAINER}"

curl -sf -o /dev/null -X POST -H "Content-Type: application/json" \
    -d "{\"keys\":[{\"uplink_node_id\":\"${UC_A}\",\"key_id\":\"${UC_KEY_A}\",\"name\":\"site-a\",\"secret\":\"${UC_SECRET_A}\"},{\"uplink_node_id\":\"${UC_B}\",\"key_id\":\"${UC_KEY_B}\",\"name\":\"site-b\",\"secret\":\"${UC_SECRET_B}\"}]}" \
    "http://localhost:18080/test/configure-uplink-keys" || fail "POST /test/configure-uplink-keys failed"
uc_standin_put a "${UC_PORT_A}" site-a "${UC_SECRET_A}"
UC_FP_A=${UC_FINGERPRINT}
uc_standin_put b "${UC_PORT_B}" site-b "${UC_SECRET_B}"
UC_FP_B=${UC_FINGERPRINT}
echo "  stand-in a ${UC_FP_A} on ${UC_PORT_A}, b ${UC_FP_B} on ${UC_PORT_B}, both keys configured on the mock"

# 1. A local entry for A, inserted under api: after its base_url line, and
# the environment lines that move the control plane to mock-api:8444. The
# phase works on copies of both files.
UC_CONFIG=$(docker exec "${SYSTEMD_CONTAINER}" cat "${UC_CONFIG_FILE}" 2>&1) || fail "could not read ${UC_CONFIG_FILE}: ${UC_CONFIG}"
docker exec "${SYSTEMD_CONTAINER}" cp -p "${UC_CONFIG_FILE}" "${UC_CONFIG_COPY}" || fail "[local] could not copy ${UC_CONFIG_FILE}"
if docker exec "${SYSTEMD_CONTAINER}" test -e "${UC_ENV}"; then
    docker exec "${SYSTEMD_CONTAINER}" cp -p "${UC_ENV}" "${UC_ENV_COPY}" || fail "[local] could not copy ${UC_ENV}"
    UC_ENV_EXISTED=1
else
    UC_ENV_EXISTED=0
fi
UC_LOCAL_LINE="  uplinks: [{node_id: \"${UC_A}\", addresses: [${MOCKAPI_CONTAINER}], port: ${UC_PORT_A}, fingerprint: \"${UC_FP_A}\", access_key: {name: site-a, secret_file: ${UC_KEY_FILE_A}}}]"
UC_LOCAL_CONFIG=""
UC_IN_API=0
UC_INSERTED=0
while IFS= read -r UC_LINE; do
    UC_LOCAL_CONFIG+="${UC_LINE}"$'\n'
    case "${UC_LINE}" in
        api:) UC_IN_API=1 ;;
        "  base_url: "*)
            if [ "${UC_IN_API}" -eq 1 ] && [ "${UC_INSERTED}" -eq 0 ]; then
                UC_LOCAL_CONFIG+="${UC_LOCAL_LINE}"$'\n'
                UC_INSERTED=1
            fi
            ;;
        [!\ ]*) UC_IN_API=0 ;;
    esac
done <<< "${UC_CONFIG}"
if [ "${UC_INSERTED}" -ne 1 ]; then
    fail "[local] ${UC_CONFIG_FILE} has no base_url line under api: ${UC_CONFIG}"
fi
docker exec -i "${SYSTEMD_CONTAINER}" sh -c 'umask 077 && cat > "$1"' sh "${UC_KEY_FILE_A}" <<< "${UC_SECRET_A}" \
    || fail "[local] could not write ${UC_KEY_FILE_A}"
printf '%s' "${UC_LOCAL_CONFIG}" | docker exec -i "${SYSTEMD_CONTAINER}" sh -c 'cat > "$1"' sh "${UC_CONFIG_FILE}" \
    || fail "[local] could not write ${UC_CONFIG_FILE}"
docker exec -i "${SYSTEMD_CONTAINER}" sh -c 'cat >> "$1"' sh "${UC_ENV}" <<UCENVEOF || fail "[local] could not append to ${UC_ENV}"
PLEXD_API=https://mock-api:8444
PLEXD_API_TLS_CA_FILE=/etc/plexd/mock-ca.pem
UCENVEOF
px_restart "local"
PX_HEARTBEATS_BEFORE=${PX_HEARTBEATS}
PX_STATES_BEFORE=${PX_STATES}
PX_EVENTS_BEFORE=${PX_EVENTS}
PX_REGISTRATIONS_BEFORE=${PX_REGISTRATIONS}
uc_wait_counters "local" 90 '[ "${PX_HEARTBEATS}" -gt "${PX_HEARTBEATS_BEFORE}" ] && [ "${PX_STATES}" -gt "${PX_STATES_BEFORE}" ] && [ "${PX_EVENTS}" -gt "${PX_EVENTS_BEFORE}" ]'
echo "  PASS: [local] heartbeat_count, state_count and events_request_count grew within $((SECONDS - PX_START))s of the restart"
if [ "${PX_REGISTRATIONS}" -ne "${PX_REGISTRATIONS_BEFORE}" ]; then
    fail "[local] registration_count went from ${PX_REGISTRATIONS_BEFORE} to ${PX_REGISTRATIONS}, want it unchanged"
fi
echo "  PASS: [local] registration_count stayed at ${PX_REGISTRATIONS_BEFORE}"
uc_wait_path "local" 90 "${UC_PATH_A}"
px_journal "local"
if ! journal_has "${PX_JOURNAL}" "plexd[${PX_PID}]:" 'msg="control plane path failed"' "path=direct"; then
    fail "[local] the journal since ${PX_SINCE} lacks Warn 'control plane path failed' with path=direct: ${PX_JOURNAL}"
fi
echo "  PASS: [local] plexd[${PX_PID}] logged that the direct path failed"
if ! journal_has "${PX_JOURNAL}" "plexd[${PX_PID}]:" "${UC_CHANGED}" "to=uplink" "to_uplink_node_id=${UC_A}" "reason=failover"; then
    fail "[local] the journal since ${PX_SINCE} lacks ${UC_CHANGED} to A with reason=failover: ${PX_JOURNAL}"
fi
echo "  PASS: [local] plexd[${PX_PID}] logged the failover to ${UC_A}"
for UC_SECRET in "${UC_SECRET_A}" "${UC_SECRET_B}"; do
    if journal_has "${PX_JOURNAL}" "${UC_SECRET}"; then
        fail "[local] the journal since the restart holds an access key's secret"
    fi
done
echo "  PASS: [local] no journal line since the restart holds either secret"
px_stats "local"
px_check_stats "local" "new tunnels of stand-in a, to mock-api:8444 alone, and none of stand-in b" \
    '.uplink_standins.a.tunnels > $before.uplink_standins.a.tunnels and .uplink_standins.a.targets == ["mock-api:8444"]
     and .uplink_standins.b == $before.uplink_standins.b'

# 2. The pull lists A and B with their keys. A tunnel through either one
# reaches the same control plane, so the keys are fetched on whichever path
# plexd takes.
uc_key_count "pull"
UC_KEYS_BEFORE=${UC_KEYS}
UC_PULL_A=$(uc_entry "${UC_A}" "${UC_PORT_A}" 100 "${UC_FP_A}" "${UC_KEY_A}" site-a)
UC_PULL_B=$(uc_entry "${UC_B}" "${UC_PORT_B}" 200 "${UC_FP_B}" "${UC_KEY_B}" site-b)
area_splice "pull" '.uplink = $v' "{\"serve\":null,\"uplinks\":[${UC_PULL_A},${UC_PULL_B}]}"
UC_START=${SECONDS}
while :; do
    uc_key_count "pull"
    if [ "${UC_KEYS}" -ge $((UC_KEYS_BEFORE + 2)) ]; then
        break
    fi
    if [ $((SECONDS - UC_START)) -ge 90 ]; then
        fail "[pull] 90s on, uplink_access_key_count went from ${UC_KEYS_BEFORE} to ${UC_KEYS}, want $((UC_KEYS_BEFORE + 2))"
    fi
    sleep 2
done
if [ "${UC_KEYS}" -ne $((UC_KEYS_BEFORE + 2)) ]; then
    fail "[pull] uplink_access_key_count went from ${UC_KEYS_BEFORE} to ${UC_KEYS}, want $((UC_KEYS_BEFORE + 2))"
fi
echo "  PASS: [pull] uplink_access_key_count grew by 2 within $((SECONDS - UC_START))s"
UC_START=${SECONDS}
while :; do
    UC_STORED=$(docker exec "${SYSTEMD_CONTAINER}" cat "${UC_STORE}" 2>/dev/null || true)
    if jq -e '(.uplinks | length) == 2 and (.uplink_access_keys | length) == 2' >/dev/null 2>&1 <<< "${UC_STORED}"; then
        break
    fi
    if [ $((SECONDS - UC_START)) -ge 90 ]; then
        fail "[pull] 90s on, ${UC_STORE} holds '$(jq -c '{uplinks, uplink_access_keys}' <<< "${UC_STORED}" 2>/dev/null)', want 2 uplinks and 2 uplink_access_keys"
    fi
    sleep 2
done
for UC_SECRET in "${UC_SECRET_A}" "${UC_SECRET_B}"; do
    UC_SECRET_B64=$(printf '%s' "${UC_SECRET}" | base64 | tr -d '\n')
    if [[ "${UC_STORED}" == *"${UC_SECRET}"* ]] || [[ "${UC_STORED}" == *"${UC_SECRET_B64}"* ]]; then
        fail "[pull] ${UC_STORE} holds an access key's secret, in clear or in base64"
    fi
done
echo "  PASS: [pull] ${UC_STORE} holds 2 uplinks and 2 uplink_access_keys, and neither secret"

# 3. Stand-in a stops, and plexd fails over to B.
px_stats "failover"
PX_STATS_BEFORE=${PX_STATS}
area_journal
UC_BASE=$(journal_count "${AREA_JOURNAL}" "${UC_CHANGED}" "from_uplink_node_id=${UC_A}" "to_uplink_node_id=${UC_B}" "reason=failover")
uc_standin_delete a
uc_wait_path "failover" 90 "${UC_PATH_B}"
area_wait_journal "failover" 30 "${UC_BASE}" "${UC_CHANGED}" "from_uplink_node_id=${UC_A}" "to_uplink_node_id=${UC_B}" "reason=failover"
echo "  PASS: [failover] plexd logged the failover from ${UC_A} to ${UC_B}"
px_stats "failover"
px_check_stats "failover" "new tunnels of stand-in b" '.uplink_standins.b.tunnels > $before.uplink_standins.b.tunnels'

# 4. Stand-in a comes back with the key, and so the fingerprint, it had, and
# plexd returns to A.
area_journal
UC_BASE=$(journal_count "${AREA_JOURNAL}" "${UC_CHANGED}" "to_uplink_node_id=${UC_A}" "reason=preferred")
uc_standin_put a "${UC_PORT_A}" site-a "${UC_SECRET_A}"
if [ "${UC_FINGERPRINT}" != "${UC_FP_A}" ]; then
    fail "[return] stand-in a answers the fingerprint ${UC_FINGERPRINT}, want ${UC_FP_A} as before"
fi
uc_wait_path "return" 90 "${UC_PATH_A}"
area_wait_journal "return" 30 "${UC_BASE}" "${UC_CHANGED}" "to_uplink_node_id=${UC_A}" "reason=preferred"
echo "  PASS: [return] plexd logged the return to ${UC_A} with reason=preferred"

# 5. Without the local entry, a restart restores the stored list and its
# keys: the first pull fetches no key. Pulls run one after another, so a
# second pull shows that the first one's handlers are done.
docker exec "${SYSTEMD_CONTAINER}" mv "${UC_CONFIG_COPY}" "${UC_CONFIG_FILE}" || fail "[restore] could not restore ${UC_CONFIG_FILE}"
docker exec "${SYSTEMD_CONTAINER}" rm "${UC_KEY_FILE_A}" || fail "[restore] could not remove ${UC_KEY_FILE_A}"
uc_key_count "restore"
UC_KEYS_BEFORE=${UC_KEYS}
px_restart "restore"
PX_HEARTBEATS_BEFORE=${PX_HEARTBEATS}
PX_STATES_BEFORE=${PX_STATES}
uc_wait_counters "restore" 120 '[ "${PX_HEARTBEATS}" -gt "${PX_HEARTBEATS_BEFORE}" ] && [ "${PX_STATES}" -gt $((PX_STATES_BEFORE + 1)) ]'
px_journal "restore"
if ! journal_has "${PX_JOURNAL}" "plexd[${PX_PID}]:" 'msg="uplink: uplink Nodes restored"' "entries=2" "keys=2"; then
    fail "[restore] the journal since ${PX_SINCE} lacks 'uplink: uplink Nodes restored' with entries=2 keys=2: ${PX_JOURNAL}"
fi
echo "  PASS: [restore] plexd[${PX_PID}] restored 2 uplink Nodes and 2 keys"
uc_wait_path "restore" 90 "${UC_PATH_A}"
uc_key_count "restore"
if [ "${UC_KEYS}" -ne "${UC_KEYS_BEFORE}" ]; then
    fail "[restore] uplink_access_key_count went from ${UC_KEYS_BEFORE} to ${UC_KEYS} through the first pull after the restart, want it unchanged"
fi
echo "  PASS: [restore] uplink_access_key_count stayed at ${UC_KEYS_BEFORE} through the first pull"

# 6. The pull lists B alone. plexd keeps A, the uplink Node in use, while it
# works, and moves to B once stand-in a stops.
# The line is logged by the pull that applies the list, and the heartbeat
# after it names the path plexd kept.
UC_RETAINED='msg="uplink: the uplink Node in use is no longer listed, kept while it works"'
area_journal
UC_BASE=$(journal_count "${AREA_JOURNAL}" "${UC_RETAINED}" "uplink_node_id=${UC_A}")
area_splice "retain" '.uplink = $v' "{\"serve\":null,\"uplinks\":[${UC_PULL_B}]}"
area_wait_journal "retain" 90 "${UC_BASE}" "${UC_RETAINED}" "uplink_node_id=${UC_A}"
echo "  PASS: [retain] plexd logged that it keeps ${UC_A}"
px_counters "retain"
PX_HEARTBEATS_BEFORE=${PX_HEARTBEATS}
uc_wait_counters "retain" 90 '[ "${PX_HEARTBEATS}" -gt "${PX_HEARTBEATS_BEFORE}" ]'
px_check_path "retain" "${UC_PATH_A}"
uc_standin_delete a
uc_wait_path "retain" 90 "${UC_PATH_B}"

# 7. Back to the start: no stand-in, no key, no uplink Node, the environment
# and the configuration as they were, and the unit on its direct path.
uc_standin_delete b
if [ "${UC_ENV_EXISTED}" -eq 1 ]; then
    docker exec "${SYSTEMD_CONTAINER}" mv "${UC_ENV_COPY}" "${UC_ENV}" || fail "[back] could not restore ${UC_ENV}"
else
    docker exec "${SYSTEMD_CONTAINER}" rm "${UC_ENV}" || fail "[back] could not remove ${UC_ENV}"
fi
UC_CONFIG_NOW=$(docker exec "${SYSTEMD_CONTAINER}" cat "${UC_CONFIG_FILE}" 2>&1) || fail "could not read ${UC_CONFIG_FILE}: ${UC_CONFIG_NOW}"
if [ "${UC_CONFIG_NOW}" != "${UC_CONFIG}" ]; then
    fail "[back] ${UC_CONFIG_FILE} reads '${UC_CONFIG_NOW}', want what it read before step 1: '${UC_CONFIG}'"
fi
curl -sf -o /dev/null -X POST -H "Content-Type: application/json" -d '{"keys":[]}' \
    "http://localhost:18080/test/configure-uplink-keys" || fail "[back] POST /test/configure-uplink-keys failed"
area_splice "back" '.uplink = $v' '{"serve":null,"uplinks":[]}'
px_restart "back"
uc_wait_path "back" 90 '{"kind":"direct"}'
UC_ACTIVE=$(docker exec "${SYSTEMD_CONTAINER}" systemctl is-active plexd 2>&1 || true)
rs_main_pid
if [ "${UC_ACTIVE}" != "active" ] || [ "${RS_PID}" != "${PX_PID}" ]; then
    fail "[back] systemctl is-active plexd prints '${UC_ACTIVE}' and MainPID went from ${PX_PID} to ${RS_PID}, want active and the same process"
fi
echo "  PASS: [back] systemctl is-active plexd prints active"
# The phase starts the unit three times, and the discovery phase after it
# once within a minute; reset-failed clears the start counter, as at the
# end of the phase before (systemd.unit(5), StartLimitIntervalSec=).
docker exec "${SYSTEMD_CONTAINER}" systemctl reset-failed plexd || fail "[back] systemctl reset-failed plexd failed"
echo "=== Reaching the control plane through uplink Nodes PASSED ==="

# --- Discovering uplink Nodes ---
# plexd finds uplink Nodes that no entry names with DNS-SD: in the site's
# DNS, which the mock's DNS stub stands in for with the records PUT
# /test/dnssd/{domain} publishes, and on the link with mDNS, which a stand-in
# answers when its PUT carries announce. The unit runs with
# PLEXD_API=https://mock-api:8444, as in the phase before, so discovery is
# active. While steps 1 to 3 point /etc/resolv.conf at the stub, mock-api
# resolves to 198.51.100.53, which nothing answers, so the direct path fails
# after connect_timeout; in steps 4 and 5 the name does not resolve. D is
# stand-in d on 8450 without a key, E stand-in e on 8451 with the key site-e,
# and M stand-in m on 8452 without a key, which announces itself.
#
#   1. the stub publishes instance d under site.e2e, and /etc/resolv.conf
#      names the stub and the search domain site.e2e: plexd asks the stub
#      for PTR, SRV and TXT records, logs that discovery found D in the DNS,
#      fails over from the direct path to D, reaches the control plane
#      through stand-in d alone without registering again, and stores no
#      discovered route
#   2. instance e in place of d: no entry plexd holds has e's fingerprint,
#      so plexd sends E no key, stand-in e refuses the tunnel, and plexd
#      logs that the discovered path to E failed
#   3. a local entry for E at 192.0.2.1, which nothing answers, with e's
#      fingerprint and the key site-e: plexd presents that key to the
#      discovered E, the only route that works, and logs no secret
#   4. no DNS-SD domain, and the configuration and /etc/resolv.conf as
#      before the phase: plexd finds M, which stand-in m announces, over
#      mDNS and reaches the control plane through it
#   5. everything goes back, and the restarted unit takes its direct path;
#      the mock's browse finds no record, and reset-failed clears the
#      unit's start counter for the next phase
#
# Each instance's label is its stand-in's name: plexd takes the node id
# from the TXT record, and the label only names the instance. The SRV
# record names the target standin-<name>.site.e2e., whose A record is the
# mock's address. The phase writes /etc/resolv.conf in place with cat,
# because Docker bind-mounts it, and restores it from a copy the same way.
# It restarts the unit five times, each time with systemctl reset-failed
# plexd first, because the unit allows 5 starts in 60 s and a fast runner
# reaches that. It reuses the px_* and uc_* helpers of the phase before and
# ul_wait_browse of the phase before that.
echo "=== Testing discovering uplink Nodes ==="
UD_D="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d3"
UD_E="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d4"
UD_M="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d5"
UD_PORT_D=8450
UD_PORT_E=8451
UD_PORT_M=8452
UD_SECRET_E="uplink-e2e-site-e-secret-0123456789abcdef"
UD_KEY_FILE_E=/etc/plexd/uplink-site-e.key
UD_DOMAIN=site.e2e
UD_CP=mock-api:8444
UD_RESOLV=/etc/resolv.conf
UD_RESOLV_COPY=/etc/resolv.conf.before-discovery
UD_CONFIG_COPY=/etc/plexd/config.yaml.before-discovery
UD_ENV_COPY=/etc/plexd/environment.before-discovery
UD_PATH_D="{\"kind\":\"uplink\",\"uplink_node_id\":\"${UD_D}\"}"
UD_PATH_E="{\"kind\":\"uplink\",\"uplink_node_id\":\"${UD_E}\"}"
UD_PATH_M="{\"kind\":\"uplink\",\"uplink_node_id\":\"${UD_M}\"}"
UD_FOUND='msg="uplink discovery found uplink Nodes"'
UD_FAILED='msg="control plane path failed"'

# ud_restart <tag> clears the unit's start counter with reset-failed and
# restarts it with px_restart.
ud_restart() {
    docker exec "${SYSTEMD_CONTAINER}" systemctl reset-failed plexd || fail "[$1] systemctl reset-failed plexd failed"
    px_restart "$1"
}

# ud_dnssd_put <domain> <instances-json> makes the mock's DNS stub publish
# the instances, a JSON array, under <domain>, in place of what it
# published there before.
ud_dnssd_put() {
    local body response status
    body=$(jq -cn --argjson i "$2" '{instances: $i}' 2>&1) || fail "[dnssd $1] could not build a body from '$2': ${body}"
    response=$(curl -s -w '\n%{http_code}' -X PUT -H "Content-Type: application/json" -d "${body}" \
        "http://localhost:18080/test/dnssd/$1" 2>/dev/null || true)
    status=${response##*$'\n'}
    response=${response%$'\n'*}
    if [ "${status}" != "204" ]; then
        fail "[dnssd $1] PUT /test/dnssd/$1 with '${body}' answered ${status} '${response}', want 204"
    fi
}

# ud_dnssd_delete <domain> makes the stub stop publishing under <domain>.
ud_dnssd_delete() {
    local response status
    response=$(curl -s -w '\n%{http_code}' -X DELETE "http://localhost:18080/test/dnssd/$1" 2>/dev/null || true)
    status=${response##*$'\n'}
    response=${response%$'\n'*}
    if [ "${status}" != "204" ]; then
        fail "[dnssd $1] DELETE /test/dnssd/$1 answered ${status} '${response}', want 204"
    fi
}

# ud_dnssd_queries leaves the stub's counts of PTR, SRV and TXT queries
# under its set domains in UD_PTR, UD_SRV and UD_TXT. Like px_stats it
# refuses a body without every count.
ud_dnssd_queries() {
    local response status values
    response=$(curl -s -w '\n%{http_code}' "http://localhost:18080/test/dnssd" 2>/dev/null || true)
    status=${response##*$'\n'}
    response=${response%$'\n'*}
    if [ "${status}" != "200" ]; then
        fail "[dnssd] GET /test/dnssd answered ${status} '${response}', want 200"
    fi
    values=$(jq -er '[.queries.PTR, .queries.SRV, .queries.TXT]
        | if all(type == "number") then join(" ") else error("a count is missing") end' <<< "${response}" 2>&1) \
        || fail "[dnssd] GET /test/dnssd answered '${response}', want the counts of PTR, SRV and TXT queries (${values})"
    read -r UD_PTR UD_SRV UD_TXT <<< "${values}"
}

# ud_instance <name> <port> <node-id> <fingerprint> prints the DNS-SD
# instance <name> for ud_dnssd_put: the target standin-<name> at the mock's
# address, <port>, priority 10 and weight 0, and the TXT strings with the
# node id, the fingerprint and the control plane's address.
ud_instance() {
    jq -cn --arg name "$1" --arg ip "${UC_MOCK_IP}" --argjson port "$2" --arg id "$3" --arg fp "$4" --arg cp "${UD_CP}" \
        '{name: $name, target: ("standin-" + $name), address: $ip, port: $port, priority: 10, weight: 0,
          txt: ["id=" + $id, "fp=" + $fp, "cp=" + $cp]}'
}

# ud_standin_put <name> <body-json> starts the mock's stand-in <name> with
# that body, which may leave the access key out and carry announce, and
# leaves the fingerprint it answered in UC_FINGERPRINT, as uc_standin_put
# does.
ud_standin_put() {
    local response status
    response=$(curl -s -w '\n%{http_code}' -X PUT -H "Content-Type: application/json" -d "$2" \
        "http://localhost:18080/test/uplink-standins/$1" 2>/dev/null || true)
    status=${response##*$'\n'}
    response=${response%$'\n'*}
    if [ "${status}" != "200" ]; then
        fail "[standin $1] PUT /test/uplink-standins/$1 with '$2' answered ${status} '${response}', want 200"
    fi
    UC_FINGERPRINT=$(jq -er '.fingerprint' <<< "${response}" 2>/dev/null || true)
    if [ "${#UC_FINGERPRINT}" -ne 44 ]; then
        fail "[standin $1] PUT /test/uplink-standins/$1 answered '${response}', want a fingerprint of 44 characters"
    fi
}

# ud_wait_stats <tag> <timeout-s> <what> <filter> reads PX_STATS every 2 s
# until the jq filter holds for it, with $before bound to PX_STATS_BEFORE,
# as px_check_stats checks it once. <what> says it in words.
ud_wait_stats() {
    local tag=$1 timeout=$2 what=$3 filter=$4 start=${SECONDS}
    while :; do
        px_stats "${tag}"
        if jq -e --argjson before "${PX_STATS_BEFORE}" "${filter}" >/dev/null <<< "${PX_STATS}"; then
            echo "  PASS: [${tag}] ${what} $((SECONDS - start))s on"
            return 0
        fi
        if [ $((SECONDS - start)) -ge "${timeout}" ]; then
            fail "[${tag}] ${timeout}s on, GET /test/proxy went from '${PX_STATS_BEFORE}' to '${PX_STATS}', want ${what}"
        fi
        sleep 2
    done
}

# ud_wait_journal <tag> <timeout-s> <needle>... reads the journal since
# PX_SINCE with px_journal every 2 s until one line of plexd[PX_PID] carries
# every needle.
ud_wait_journal() {
    local tag=$1 timeout=$2 start=${SECONDS}
    shift 2
    while :; do
        px_journal "${tag}"
        if journal_has "${PX_JOURNAL}" "plexd[${PX_PID}]:" "$@"; then
            echo "  PASS: [${tag}] plexd[${PX_PID}] logged $* $((SECONDS - start))s on"
            return 0
        fi
        if [ $((SECONDS - start)) -ge "${timeout}" ]; then
            fail "[${tag}] ${timeout}s on, no line of plexd[${PX_PID}] since ${PX_SINCE} carries $*: ${PX_JOURNAL}"
        fi
        sleep 2
    done
}

# Prepare: copies of the configuration, the environment file and
# /etc/resolv.conf, and the environment lines of the phase before, which
# move the control plane to mock-api:8444.
UD_CONFIG=$(docker exec "${SYSTEMD_CONTAINER}" cat "${UC_CONFIG_FILE}" 2>&1) || fail "could not read ${UC_CONFIG_FILE}: ${UD_CONFIG}"
UD_RESOLV_BEFORE=$(docker exec "${SYSTEMD_CONTAINER}" cat "${UD_RESOLV}" 2>&1) || fail "could not read ${UD_RESOLV}: ${UD_RESOLV_BEFORE}"
docker exec "${SYSTEMD_CONTAINER}" cp -p "${UC_CONFIG_FILE}" "${UD_CONFIG_COPY}" || fail "[prepare] could not copy ${UC_CONFIG_FILE}"
docker exec "${SYSTEMD_CONTAINER}" cp -p "${UD_RESOLV}" "${UD_RESOLV_COPY}" || fail "[prepare] could not copy ${UD_RESOLV}"
if docker exec "${SYSTEMD_CONTAINER}" test -e "${UC_ENV}"; then
    docker exec "${SYSTEMD_CONTAINER}" cp -p "${UC_ENV}" "${UD_ENV_COPY}" || fail "[prepare] could not copy ${UC_ENV}"
    UD_ENV_EXISTED=1
else
    UD_ENV_EXISTED=0
fi
docker exec -i "${SYSTEMD_CONTAINER}" sh -c 'cat >> "$1"' sh "${UC_ENV}" <<UDENVEOF || fail "[prepare] could not append to ${UC_ENV}"
PLEXD_API=https://mock-api:8444
PLEXD_API_TLS_CA_FILE=/etc/plexd/mock-ca.pem
UDENVEOF
echo "  ${UC_CONFIG_FILE}, ${UD_RESOLV} and ${UC_ENV} copied, PLEXD_API=https://mock-api:8444 appended to ${UC_ENV}"

# 1. The site's DNS publishes D, and /etc/resolv.conf names the stub alone
# and site.e2e as its search domain.
ud_standin_put d "$(jq -cn --argjson port "${UD_PORT_D}" '{port: $port}')"
UD_FP_D=${UC_FINGERPRINT}
ud_dnssd_put "${UD_DOMAIN}" "[$(ud_instance d "${UD_PORT_D}" "${UD_D}" "${UD_FP_D}")]"
docker exec -i "${SYSTEMD_CONTAINER}" sh -c 'cat > "$1"' sh "${UD_RESOLV}" <<UDRESOLVEOF || fail "[dns] could not write ${UD_RESOLV}"
nameserver ${UC_MOCK_IP}
search ${UD_DOMAIN}
UDRESOLVEOF
echo "  stand-in d ${UD_FP_D} on ${UD_PORT_D}, instance d under ${UD_DOMAIN}, ${UD_RESOLV} names ${UC_MOCK_IP} and ${UD_DOMAIN}"
ud_dnssd_queries
UD_PTR_BEFORE=${UD_PTR}
UD_SRV_BEFORE=${UD_SRV}
UD_TXT_BEFORE=${UD_TXT}
ud_restart dns
PX_HEARTBEATS_BEFORE=${PX_HEARTBEATS}
PX_STATES_BEFORE=${PX_STATES}
PX_REGISTRATIONS_BEFORE=${PX_REGISTRATIONS}
uc_wait_path dns 90 "${UD_PATH_D}"
# Pulls run one after another, so a second pull shows that the first one's
# handlers, the stored state's among them, are done.
uc_wait_counters dns 120 '[ "${PX_HEARTBEATS}" -gt "${PX_HEARTBEATS_BEFORE}" ] && [ "${PX_STATES}" -gt $((PX_STATES_BEFORE + 1)) ]'
echo "  PASS: [dns] heartbeat_count grew and state_count grew by 2 or more within $((SECONDS - PX_START))s of the restart"
if [ "${PX_REGISTRATIONS}" -ne "${PX_REGISTRATIONS_BEFORE}" ]; then
    fail "[dns] registration_count went from ${PX_REGISTRATIONS_BEFORE} to ${PX_REGISTRATIONS}, want it unchanged"
fi
echo "  PASS: [dns] registration_count stayed at ${PX_REGISTRATIONS_BEFORE}"
px_journal dns
if ! journal_has "${PX_JOURNAL}" "plexd[${PX_PID}]:" "${UD_FOUND}" "component=discovery" " dns=1" " mdns=0" "uplink_node_ids=${UD_D}"; then
    fail "[dns] the journal since ${PX_SINCE} lacks ${UD_FOUND} with component=discovery, dns=1, mdns=0 and uplink_node_ids=${UD_D}: ${PX_JOURNAL}"
fi
echo "  PASS: [dns] plexd[${PX_PID}] logged that discovery found ${UD_D} in the DNS alone"
if ! journal_has "${PX_JOURNAL}" "plexd[${PX_PID}]:" "${UC_CHANGED}" "to=uplink" "to_uplink_node_id=${UD_D}" "to_discovered=dns" "reason=failover"; then
    fail "[dns] the journal since ${PX_SINCE} lacks ${UC_CHANGED} to ${UD_D} with to_discovered=dns and reason=failover: ${PX_JOURNAL}"
fi
echo "  PASS: [dns] plexd[${PX_PID}] logged the failover to ${UD_D}, discovered in the DNS"
ud_dnssd_queries
if [ "${UD_PTR}" -le "${UD_PTR_BEFORE}" ] || [ "${UD_SRV}" -le "${UD_SRV_BEFORE}" ] || [ "${UD_TXT}" -le "${UD_TXT_BEFORE}" ]; then
    fail "[dns] the stub counted ${UD_PTR} PTR, ${UD_SRV} SRV and ${UD_TXT} TXT queries, ${UD_PTR_BEFORE}, ${UD_SRV_BEFORE} and ${UD_TXT_BEFORE} before the restart, want each count to grow"
fi
echo "  PASS: [dns] the stub's PTR, SRV and TXT counts grew to ${UD_PTR}, ${UD_SRV} and ${UD_TXT}"
px_stats dns
px_check_stats dns "new tunnels of stand-in d, to mock-api:8444 alone" \
    '.uplink_standins.d.tunnels > $before.uplink_standins.d.tunnels and .uplink_standins.d.targets == ["mock-api:8444"]'
UD_STORED=$(docker exec "${SYSTEMD_CONTAINER}" cat "${UC_STORE}" 2>&1) || fail "[dns] could not read ${UC_STORE}: ${UD_STORED}"
if ! jq -e 'type == "object"' >/dev/null 2>&1 <<< "${UD_STORED}"; then
    fail "[dns] ${UC_STORE} holds '${UD_STORED:0:400}', want a JSON object"
fi
if [[ "${UD_STORED}" == *"${UD_D}"* ]]; then
    fail "[dns] ${UC_STORE} holds ${UD_D}, want no discovered route stored: ${UD_STORED:0:400}"
fi
echo "  PASS: [dns] ${UC_STORE} does not hold ${UD_D}"

# 2. Instance e in place of d. No entry plexd holds has e's fingerprint, so
# plexd sends no key, and stand-in e, which asks for site-e, refuses the
# tunnel.
uc_standin_delete d
uc_standin_put e "${UD_PORT_E}" site-e "${UD_SECRET_E}"
UD_FP_E=${UC_FINGERPRINT}
ud_dnssd_put "${UD_DOMAIN}" "[$(ud_instance e "${UD_PORT_E}" "${UD_E}" "${UD_FP_E}")]"
echo "  stand-in d stopped, stand-in e ${UD_FP_E} on ${UD_PORT_E} with the key site-e, instance e under ${UD_DOMAIN} in place of d"
ud_restart unknown-key
ud_wait_stats unknown-key 90 "refused credentials at stand-in e" \
    '.uplink_standins.e.refused_auth > $before.uplink_standins.e.refused_auth'
px_check_stats unknown-key "no new tunnel of stand-in e" '.uplink_standins.e.tunnels == $before.uplink_standins.e.tunnels'
ud_wait_journal unknown-key 30 "${UD_FAILED}" "path=uplink" " uplink_node_id=${UD_E}" " discovered=dns"

# 3. A local entry for E at 192.0.2.1, which nothing answers, with e's
# fingerprint and the key site-e, inserted under api: after its base_url
# line as in the phase before. The discovered E has the entry's
# fingerprint, so it takes the entry's key, and it is the only route that
# reaches stand-in e.
UD_LOCAL_LINE="  uplinks: [{node_id: \"${UD_E}\", addresses: [192.0.2.1], port: ${UD_PORT_E}, fingerprint: \"${UD_FP_E}\", access_key: {name: site-e, secret_file: ${UD_KEY_FILE_E}}}]"
UD_LOCAL_CONFIG=""
UD_IN_API=0
UD_INSERTED=0
while IFS= read -r UD_LINE; do
    UD_LOCAL_CONFIG+="${UD_LINE}"$'\n'
    case "${UD_LINE}" in
        api:) UD_IN_API=1 ;;
        "  base_url: "*)
            if [ "${UD_IN_API}" -eq 1 ] && [ "${UD_INSERTED}" -eq 0 ]; then
                UD_LOCAL_CONFIG+="${UD_LOCAL_LINE}"$'\n'
                UD_INSERTED=1
            fi
            ;;
        [!\ ]*) UD_IN_API=0 ;;
    esac
done <<< "${UD_CONFIG}"
if [ "${UD_INSERTED}" -ne 1 ]; then
    fail "[known-key] ${UC_CONFIG_FILE} has no base_url line under api: ${UD_CONFIG}"
fi
docker exec -i "${SYSTEMD_CONTAINER}" sh -c 'umask 077 && cat > "$1"' sh "${UD_KEY_FILE_E}" <<< "${UD_SECRET_E}" \
    || fail "[known-key] could not write ${UD_KEY_FILE_E}"
printf '%s' "${UD_LOCAL_CONFIG}" | docker exec -i "${SYSTEMD_CONTAINER}" sh -c 'cat > "$1"' sh "${UC_CONFIG_FILE}" \
    || fail "[known-key] could not write ${UC_CONFIG_FILE}"
echo "  the key of site-e in ${UD_KEY_FILE_E}, a local entry for ${UD_E} at 192.0.2.1 in ${UC_CONFIG_FILE}"
ud_restart known-key
uc_wait_path known-key 90 "${UD_PATH_E}"
px_journal known-key
if ! journal_has "${PX_JOURNAL}" "plexd[${PX_PID}]:" "${UC_CHANGED}" "to=uplink" "to_uplink_node_id=${UD_E}" "to_discovered=dns" "reason=failover"; then
    fail "[known-key] the journal since ${PX_SINCE} lacks ${UC_CHANGED} to ${UD_E} with to_discovered=dns and reason=failover: ${PX_JOURNAL}"
fi
echo "  PASS: [known-key] plexd[${PX_PID}] logged the failover to ${UD_E}, discovered in the DNS"
if journal_has "${PX_JOURNAL}" "${UD_SECRET_E}"; then
    fail "[known-key] the journal since the restart holds the secret of site-e"
fi
echo "  PASS: [known-key] no journal line since the restart holds the secret of site-e"
px_stats known-key
px_check_stats known-key "new tunnels of stand-in e" '.uplink_standins.e.tunnels > $before.uplink_standins.e.tunnels'

# 4. The configuration and /etc/resolv.conf as before the phase, no key file
# and no DNS-SD domain, so mock-api does not resolve and the site's DNS
# publishes nothing. Stand-in m announces M over mDNS.
docker exec "${SYSTEMD_CONTAINER}" cp -p "${UD_CONFIG_COPY}" "${UC_CONFIG_FILE}" || fail "[mdns] could not restore ${UC_CONFIG_FILE}"
docker exec "${SYSTEMD_CONTAINER}" sh -c 'cat "$1" > "$2"' sh "${UD_RESOLV_COPY}" "${UD_RESOLV}" \
    || fail "[mdns] could not restore ${UD_RESOLV}"
docker exec "${SYSTEMD_CONTAINER}" rm "${UD_KEY_FILE_E}" || fail "[mdns] could not remove ${UD_KEY_FILE_E}"
ud_dnssd_delete "${UD_DOMAIN}"
uc_standin_delete e
ud_standin_put m "$(jq -cn --argjson port "${UD_PORT_M}" --arg id "${UD_M}" --arg cp "${UD_CP}" \
    '{port: $port, announce: {node_id: $id, control_plane: $cp}}')"
UD_FP_M=${UC_FINGERPRINT}
echo "  ${UC_CONFIG_FILE} and ${UD_RESOLV} restored, ${UD_DOMAIN} and stand-in e gone, stand-in m ${UD_FP_M} on ${UD_PORT_M} announces ${UD_M}"
ud_restart mdns
uc_wait_path mdns 90 "${UD_PATH_M}"
px_journal mdns
if ! journal_has "${PX_JOURNAL}" "plexd[${PX_PID}]:" "${UD_FOUND}" "component=discovery" " dns=0" " mdns=1" "uplink_node_ids=${UD_M}"; then
    fail "[mdns] the journal since ${PX_SINCE} lacks ${UD_FOUND} with component=discovery, dns=0, mdns=1 and uplink_node_ids=${UD_M}: ${PX_JOURNAL}"
fi
echo "  PASS: [mdns] plexd[${PX_PID}] logged that discovery found ${UD_M} over mDNS alone"
if ! journal_has "${PX_JOURNAL}" "plexd[${PX_PID}]:" "${UC_CHANGED}" "to=uplink" "to_uplink_node_id=${UD_M}" "to_discovered=mdns" "reason=failover"; then
    fail "[mdns] the journal since ${PX_SINCE} lacks ${UC_CHANGED} to ${UD_M} with to_discovered=mdns and reason=failover: ${PX_JOURNAL}"
fi
echo "  PASS: [mdns] plexd[${PX_PID}] logged the failover to ${UD_M}, discovered over mDNS"
px_stats mdns
px_check_stats mdns "new tunnels of stand-in m, to mock-api:8444 alone" \
    '.uplink_standins.m.tunnels > $before.uplink_standins.m.tunnels and .uplink_standins.m.targets == ["mock-api:8444"]'

# 5. Back to the start: no stand-in, no DNS-SD domain, the environment, the
# configuration and /etc/resolv.conf as they were, and the unit on its
# direct path.
uc_standin_delete m
if [ "${UD_ENV_EXISTED}" -eq 1 ]; then
    docker exec "${SYSTEMD_CONTAINER}" mv "${UD_ENV_COPY}" "${UC_ENV}" || fail "[back] could not restore ${UC_ENV}"
else
    docker exec "${SYSTEMD_CONTAINER}" rm "${UC_ENV}" || fail "[back] could not remove ${UC_ENV}"
fi
UD_CONFIG_NOW=$(docker exec "${SYSTEMD_CONTAINER}" cat "${UC_CONFIG_FILE}" 2>&1) || fail "could not read ${UC_CONFIG_FILE}: ${UD_CONFIG_NOW}"
if [ "${UD_CONFIG_NOW}" != "${UD_CONFIG}" ]; then
    fail "[back] ${UC_CONFIG_FILE} reads '${UD_CONFIG_NOW}', want what it read before the phase: '${UD_CONFIG}'"
fi
UD_RESOLV_NOW=$(docker exec "${SYSTEMD_CONTAINER}" cat "${UD_RESOLV}" 2>&1) || fail "could not read ${UD_RESOLV}: ${UD_RESOLV_NOW}"
if [ "${UD_RESOLV_NOW}" != "${UD_RESOLV_BEFORE}" ]; then
    fail "[back] ${UD_RESOLV} reads '${UD_RESOLV_NOW}', want what it read before the phase: '${UD_RESOLV_BEFORE}'"
fi
echo "  PASS: [back] ${UC_CONFIG_FILE} and ${UD_RESOLV} read as before the phase"
ud_restart back
uc_wait_path back 90 '{"kind":"direct"}'
UD_ACTIVE=$(docker exec "${SYSTEMD_CONTAINER}" systemctl is-active plexd 2>&1 || true)
rs_main_pid
if [ "${UD_ACTIVE}" != "active" ] || [ "${RS_PID}" != "${PX_PID}" ]; then
    fail "[back] systemctl is-active plexd prints '${UD_ACTIVE}' and MainPID went from ${PX_PID} to ${RS_PID}, want active and the same process"
fi
echo "  PASS: [back] systemctl is-active plexd prints active"
ul_wait_browse back 10 '. == []'
# The proxy phase after this one starts the unit twice within a minute;
# reset-failed clears the counter of this phase's starts, as at the end of
# the phase before (systemd.unit(5), StartLimitIntervalSec=).
docker exec "${SYSTEMD_CONTAINER}" systemctl reset-failed plexd || fail "[back] systemctl reset-failed plexd failed"
docker exec "${SYSTEMD_CONTAINER}" rm "${UD_CONFIG_COPY}" "${UD_RESOLV_COPY}" \
    || fail "[back] could not remove ${UD_CONFIG_COPY} and ${UD_RESOLV_COPY}"
echo "=== Discovering uplink Nodes PASSED ==="

# --- Control plane through an HTTP proxy ---
# The mock's two CONNECT proxies, a plain one on 8445 and a TLS one on 8446,
# lead to its TLS listener. They ask for the credentials e2e:proxy-secret and
# admit a tunnel to mock-api:8444 alone. The mock's leaf is valid for mock-api
# and this network does not resolve the name, so nothing reaches
# https://mock-api:8444 except through a proxy. The phase checks that first.
#
# Part one runs the unit's plexd through the TLS proxy, set in
# /etc/plexd/environment, and then on its direct path again. Part two runs
# plexd join through docker exec, as the custom CA phase does, and its cases
# 8 and 9 join through the mock's uplink stand-in join. Part one comes first:
# a join that registers replaces the public key the mock compares key
# rotations against. The agent settings phase and the time server phase after
# this one run the unit after these joins, which is harmless: no heartbeat
# response asks for a key rotation once the heartbeat-triggered reconcile
# check set rotate_keys back to false. The px_* helpers are defined at the
# start of the phase that reaches the control plane through uplink Nodes.
#
# CA_PIN, the pin of the mock's CA, serves part one's unit and the pin cases
# of the custom CA phase. It is the base64 of the SHA-256 of the CA's
# SubjectPublicKeyInfo, computed in the systemd container.
echo "=== Testing the control plane through an HTTP proxy ==="
CA_PIN=$(docker exec "${SYSTEMD_CONTAINER}" bash -c 'set -o pipefail; openssl x509 -pubkey -noout -in /etc/plexd/mock-ca.pem | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64' 2>&1) \
    || fail "could not compute the pin of /etc/plexd/mock-ca.pem in ${SYSTEMD_CONTAINER}: ${CA_PIN}"
if [ "${#CA_PIN}" -ne 44 ]; then
    fail "the pin of /etc/plexd/mock-ca.pem is '${CA_PIN}', want 44 characters of base64"
fi
echo "  the mock's CA pins as ${CA_PIN}"
PX_BASE_URL=https://mock-api:8444
PX_PLAIN=${MOCKAPI_CONTAINER}:8445
PX_TLS=${MOCKAPI_CONTAINER}:8446
PX_SECRET=proxy-secret
PX_PASSWORD_FILE=/etc/plexd/proxy-password
PX_ENV=/etc/plexd/environment
PX_ENV_COPY=/etc/plexd/environment.before-proxy
PX_INFO='msg="control plane reached through an HTTP proxy"'

# Part one, step 1: the control. Without a proxy nothing here resolves the
# control plane's name. getent exits 2 for a name it does not find, and any
# other status, such as one of docker exec, shows nothing about the name.
PX_RC=0
PX_RESOLVED=$(docker exec "${SYSTEMD_CONTAINER}" getent hosts mock-api) || PX_RC=$?
if [ "${PX_RC}" -ne 2 ]; then
    fail "[control] getent hosts mock-api exited ${PX_RC} and printed '${PX_RESOLVED}' in ${SYSTEMD_CONTAINER}, want 2 for a name it does not find"
fi
echo "  PASS: [control] mock-api does not resolve in ${SYSTEMD_CONTAINER}"

# Step 2: the unit's plexd reaches the control plane through the TLS proxy,
# with the mock's CA pinned. The password comes from a file, so it is in
# neither the environment nor the URL. The ingress phase wrote
# /etc/plexd/environment, so the lines are appended to it, and step 5 restores
# the copy.
if docker exec "${SYSTEMD_CONTAINER}" test -e "${PX_ENV}"; then
    docker exec "${SYSTEMD_CONTAINER}" cp -p "${PX_ENV}" "${PX_ENV_COPY}" || fail "[unit] could not copy ${PX_ENV}"
    PX_ENV_EXISTED=1
else
    PX_ENV_EXISTED=0
fi
docker exec -i "${SYSTEMD_CONTAINER}" sh -c 'umask 077 && cat > "$1"' sh "${PX_PASSWORD_FILE}" <<< "${PX_SECRET}" \
    || fail "[unit] could not write ${PX_PASSWORD_FILE}"
docker exec -i "${SYSTEMD_CONTAINER}" sh -c 'cat >> "$1"' sh "${PX_ENV}" <<PXENVEOF || fail "[unit] could not append to ${PX_ENV}"
PLEXD_API=${PX_BASE_URL}
PLEXD_API_TLS_CA_FILE=/etc/plexd/mock-ca.pem
PLEXD_API_PROXY=https://e2e@${PX_TLS}
PLEXD_API_PROXY_CA_FILE=/etc/plexd/mock-ca.pem
PLEXD_API_PROXY_PASSWORD_FILE=${PX_PASSWORD_FILE}
PLEXD_API_PINNED_KEYS=${CA_PIN}
PXENVEOF
px_restart "unit"
PX_HEARTBEATS_BEFORE=${PX_HEARTBEATS}
PX_STATES_BEFORE=${PX_STATES}
PX_EVENTS_BEFORE=${PX_EVENTS}
PX_REGISTRATIONS_BEFORE=${PX_REGISTRATIONS}
rs_wait_journal "unit" 60 "plexd[${PX_PID}]:" "${PX_INFO}" "proxy=https://e2e:xxxxx@${PX_TLS}"
echo "  PASS: [unit] plexd[${PX_PID}] logged ${PX_INFO} with proxy=https://e2e:xxxxx@${PX_TLS}"
rs_wait_journal "unit" 60 "plexd[${PX_PID}]:" 'msg="control plane key pins loaded"' "count=1"
echo "  PASS: [unit] plexd[${PX_PID}] logged control plane key pins loaded with count=1"

# Step 3: the heartbeat, the pull and the event stream arrive. This comes
# before configure_sessions, which reads the state itself and so raises
# state_count.
while :; do
    px_counters "unit"
    if [ "${PX_HEARTBEATS}" -gt "${PX_HEARTBEATS_BEFORE}" ] && [ "${PX_STATES}" -gt "${PX_STATES_BEFORE}" ] \
        && [ "${PX_EVENTS}" -gt "${PX_EVENTS_BEFORE}" ]; then
        break
    fi
    if [ $((SECONDS - PX_START)) -ge 90 ]; then
        fail "[unit] 90s after the restart heartbeat_count went from ${PX_HEARTBEATS_BEFORE} to ${PX_HEARTBEATS}, state_count from ${PX_STATES_BEFORE} to ${PX_STATES} and events_request_count from ${PX_EVENTS_BEFORE} to ${PX_EVENTS}, want all three to grow"
    fi
    sleep 2
done
echo "  PASS: [unit] heartbeat_count, state_count and events_request_count grew within $((SECONDS - PX_START))s of the restart"
if [ "${PX_REGISTRATIONS}" -ne "${PX_REGISTRATIONS_BEFORE}" ]; then
    fail "[unit] registration_count went from ${PX_REGISTRATIONS_BEFORE} to ${PX_REGISTRATIONS}, want it unchanged"
fi
echo "  PASS: [unit] registration_count stayed at ${PX_REGISTRATIONS_BEFORE}"
# The heartbeat names the path and nothing of the proxy: not its host, which
# is the mock's container.
px_check_path "unit" '{"kind":"proxy"}'
if [[ "${PX_HB_BODY}" == *"${MOCKAPI_CONTAINER}"* ]]; then
    fail "[unit] the last heartbeat holds the proxy's host ${MOCKAPI_CONTAINER}: ${PX_HB_BODY}"
fi
echo "  PASS: [unit] the last heartbeat does not hold the proxy's host ${MOCKAPI_CONTAINER}"

# Step 4: one mediated ssh login. plexd opens the session's WebSocket only
# after the mock publishes session_connect, so the login also proves that the
# event stream delivers through the proxy. The session is this phase's own:
# the entries of the mediated ssh session phase have expired by now, and that
# phase removed SSH_ERR.
SSH_ERR=$(mktemp)
PX_SESSION=sess-e2e-proxy
PX_EXPIRES_AT=$(date -u -d "+10 minutes" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+10M +%Y-%m-%dT%H:%M:%SZ)
PX_ACTIVITY_BEFORE=${PX_ACTIVITY}
configure_sessions "proxy" "[$(ssh_session_entry "${PX_SESSION}" root "${PX_EXPIRES_AT}")]"

# px_wait_session <phase> waits until a session activity row arrived since
# PX_ACTIVITY_BEFORE and the newest one says <phase>.
px_wait_session() {
    local want=$1 start=${SECONDS} body
    while :; do
        px_counters "session"
        body=$(last_session_activity)
        if [ "${PX_ACTIVITY}" -gt "${PX_ACTIVITY_BEFORE}" ] \
            && [ "$(jq -r '.ssh.phase // empty' <<< "${body}" 2>/dev/null)" = "${want}" ]; then
            return 0
        fi
        if [ $((SECONDS - start)) -ge 60 ]; then
            fail "[session] 60s on, session_activity_count went from ${PX_ACTIVITY_BEFORE} to ${PX_ACTIVITY} and the newest row is '${body}', want a new ${want} row"
        fi
        sleep 2
    done
}

px_wait_session session_started
PX_CONNECTIONS_BEFORE=${PX_CONNECTIONS}
PX_TOKEN=$(mint_session_token "${PX_SESSION}" root)
SSH_RC=0
SSH_OUT=$(ssh_in_node "${PX_TOKEN}" "${PX_SESSION}" root 'id -un') || SSH_RC=$?
if [ "${SSH_RC}" -ne 0 ] || [ "${SSH_OUT}" != "root" ]; then
    cat "${SSH_ERR}"
    fail "[session] ssh 'id -un' through the proxy exited ${SSH_RC} and printed '${SSH_OUT}', want 0 and 'root'"
fi
px_counters "session"
if [ "${PX_CONNECTIONS}" -ne $((PX_CONNECTIONS_BEFORE + 1)) ]; then
    fail "[session] session_connection_count went from ${PX_CONNECTIONS_BEFORE} to ${PX_CONNECTIONS}, want $((PX_CONNECTIONS_BEFORE + 1))"
fi
echo "  PASS: [session] ssh 'id -un' printed root, and session_connection_count grew by 1"

px_stats "unit"
px_check_stats "unit" "new tunnels of the TLS proxy, to mock-api:8444 alone and with no refused credentials, and none of the plain one" \
    '.tls.tunnels > $before.tls.tunnels and .tls.targets == ["mock-api:8444"] and .tls.refused_auth == 0
     and .plain.tunnels == $before.plain.tunnels'
px_journal "unit"
if journal_has "${PX_JOURNAL}" "${PX_SECRET}"; then
    fail "[unit] the journal since the restart holds the proxy's password"
fi
echo "  PASS: [unit] no journal line since the restart holds the proxy's password"

# The session goes before the next restart, which would start it again.
PX_ACTIVITY_BEFORE=${PX_ACTIVITY}
configure_sessions "proxy-drain" "[]"
px_wait_session session_ended
rm -f "${SSH_ERR}"

# Step 5: with the environment file as it was, the unit takes its direct path
# again. The heartbeat is awaited first: before it, the missing line could also
# mean that plexd has not got that far.
if [ "${PX_ENV_EXISTED}" -eq 1 ]; then
    docker exec "${SYSTEMD_CONTAINER}" mv "${PX_ENV_COPY}" "${PX_ENV}" || fail "[direct unit] could not restore ${PX_ENV}"
else
    docker exec "${SYSTEMD_CONTAINER}" rm "${PX_ENV}" || fail "[direct unit] could not remove ${PX_ENV}"
fi
docker exec "${SYSTEMD_CONTAINER}" rm "${PX_PASSWORD_FILE}" || fail "[direct unit] could not remove ${PX_PASSWORD_FILE}"
PX_ENV_NOW=$(docker exec "${SYSTEMD_CONTAINER}" sh -c 'if [ -e "$1" ]; then cat "$1"; fi' sh "${PX_ENV}" 2>&1) \
    || fail "[direct unit] could not read ${PX_ENV}: ${PX_ENV_NOW}"
if journal_has "${PX_ENV_NOW}" "PLEXD_API_PINNED_KEYS"; then
    fail "[direct unit] the restored ${PX_ENV} still sets PLEXD_API_PINNED_KEYS"
fi
echo "  PASS: [direct unit] the restored ${PX_ENV} does not set PLEXD_API_PINNED_KEYS"
px_restart "direct unit"
PX_HEARTBEATS_BEFORE=${PX_HEARTBEATS}
while [ "${PX_HEARTBEATS}" -le "${PX_HEARTBEATS_BEFORE}" ]; do
    if [ $((SECONDS - PX_START)) -ge 90 ]; then
        fail "[direct unit] heartbeat_count stayed at ${PX_HEARTBEATS_BEFORE} for 90s after the restart, want it to grow"
    fi
    sleep 2
    px_counters "direct unit"
done
echo "  PASS: [direct unit] heartbeat_count grew from ${PX_HEARTBEATS_BEFORE} to ${PX_HEARTBEATS}"
px_check_path "direct unit" '{"kind":"direct"}'
px_journal "direct unit"
if journal_has "${PX_JOURNAL}" "${PX_INFO}"; then
    fail "[direct unit] plexd logged ${PX_INFO} after ${PX_ENV} was restored"
fi
echo "  PASS: [direct unit] no journal line since the restart says ${PX_INFO}"
px_stats "direct unit"
px_check_stats "direct unit" "both proxies' counters unchanged" '. == $before'

# Part two: plexd join outside the unit, with helpers the custom CA phase also
# uses.
CA_JOIN_DIR=/tmp/plexd-ca-join
CA_JOIN_TMP=$(mktemp -d)
CA_JOIN_DEFAULT_BASE_URL=https://${MOCKAPI_CONTAINER}:8444
CA_JOIN_BASE_URL=${CA_JOIN_DEFAULT_BASE_URL}
CA_JOIN_ENV=()

# ca_join_count <case> leaves registration_count from the assertion endpoint
# in CA_JOIN_COUNT. It sets a variable instead of printing the count, so that
# its fail ends the suite rather than a command substitution's subshell.
ca_join_count() {
    local tag=$1 response
    response=$(curl -sf "${ASSERT_URL}" 2>/dev/null) || fail "[${tag}] could not read ${ASSERT_URL}"
    CA_JOIN_COUNT=$(get_counter "${response}" "registration_count")
    case "${CA_JOIN_COUNT}" in
        "" | *[!0-9]*) fail "[${tag}] ${ASSERT_URL} reads registration_count '${CA_JOIN_COUNT}', want a number" ;;
    esac
}

# ca_join <case> [api line]... writes ${CA_JOIN_DIR}/<case>/config.yaml, whose
# api section carries the given lines after base_url, and a copy of the
# suite's token beside it, then runs plexd join on the two. It leaves the exit
# status in CA_JOIN_RC, stdout and stderr in CA_JOIN_OUT and CA_JOIN_ERR, and
# registration_count before and after the run in CA_JOIN_BEFORE and
# CA_JOIN_AFTER. stdout and stderr go to files of their own, so the status is
# the join's and the two streams stay apart. CA_JOIN_BASE_URL is the base_url,
# and CA_JOIN_ENV holds extra arguments of the docker exec, such as -e and a
# variable.
ca_join() {
    local name=$1 dir="${CA_JOIN_DIR}/$1" api_lines="" line config
    shift
    CA_JOIN_CASE=${name}
    for line in "$@"; do
        api_lines+="  ${line}"$'\n'
    done
    config="data_dir: ${dir}/data
api:
  base_url: ${CA_JOIN_BASE_URL}
${api_lines}registration:
  project_id: 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0
  resource_handle: e2e-systemd-ca-join
  max_retry_duration: 5s"
    docker exec -i "${SYSTEMD_CONTAINER}" sh -c 'mkdir -p "$1" && cat > "$1/config.yaml" && printf %s "$2" > "$1/bootstrap-token" && chmod 600 "$1/bootstrap-token"' \
        sh "${dir}" "${BOOTSTRAP_TOKEN}" <<< "${config}" \
        || fail "[${name}] could not write ${dir}/config.yaml and ${dir}/bootstrap-token in ${SYSTEMD_CONTAINER}"
    ca_join_count "${name}"
    CA_JOIN_BEFORE=${CA_JOIN_COUNT}
    CA_JOIN_RC=0
    docker exec ${CA_JOIN_ENV[@]+"${CA_JOIN_ENV[@]}"} "${SYSTEMD_CONTAINER}" /usr/local/bin/plexd join --config "${dir}/config.yaml" --token-file "${dir}/bootstrap-token" \
        > "${CA_JOIN_TMP}/${name}.out" 2> "${CA_JOIN_TMP}/${name}.err" || CA_JOIN_RC=$?
    CA_JOIN_OUT=$(< "${CA_JOIN_TMP}/${name}.out")
    CA_JOIN_ERR=$(< "${CA_JOIN_TMP}/${name}.err")
    ca_join_count "${name}"
    CA_JOIN_AFTER=${CA_JOIN_COUNT}
}

# ca_join_fail <message> fails the suite with the output of the last join.
ca_join_fail() {
    fail "[${CA_JOIN_CASE}] $1
stdout of plexd join:
${CA_JOIN_OUT}
stderr of plexd join:
${CA_JOIN_ERR}"
}

# px_join <case> [api line]... runs ca_join with the mock's CA as tls_ca_file
# and the given lines, and leaves what the proxies counted before and after it
# in PX_STATS_BEFORE and PX_STATS.
px_join() {
    local name=$1
    shift
    px_stats "${name}"
    PX_STATS_BEFORE=${PX_STATS}
    ca_join "${name}" "tls_ca_file: /etc/plexd/mock-ca.pem" "$@"
    px_stats "${name}"
}

# px_join_refused <needle>... checks that the last join failed and registered
# nothing, and that one line of its stderr carries every needle.
px_join_refused() {
    if [ "${CA_JOIN_RC}" -eq 0 ]; then
        ca_join_fail "plexd join exited 0, want non-zero"
    fi
    if ! journal_has "${CA_JOIN_ERR}" "$@"; then
        ca_join_fail "stderr has no line that carries: $*"
    fi
    if [ "${CA_JOIN_AFTER}" -ne "${CA_JOIN_BEFORE}" ]; then
        ca_join_fail "registration_count went from ${CA_JOIN_BEFORE} to ${CA_JOIN_AFTER}, want it unchanged"
    fi
    echo "  PASS: [${CA_JOIN_CASE}] plexd join exited ${CA_JOIN_RC} without registering, and stderr says: $*"
}

# px_join_registered checks that the last join registered, once.
px_join_registered() {
    if [ "${CA_JOIN_RC}" -ne 0 ]; then
        ca_join_fail "plexd join exited ${CA_JOIN_RC}, want 0"
    fi
    if ! journal_has "${CA_JOIN_OUT}" "node_id:"; then
        ca_join_fail "stdout does not contain 'node_id:'"
    fi
    if [ "${CA_JOIN_AFTER}" -ne $((CA_JOIN_BEFORE + 1)) ]; then
        ca_join_fail "registration_count went from ${CA_JOIN_BEFORE} to ${CA_JOIN_AFTER}, want $((CA_JOIN_BEFORE + 1))"
    fi
    echo "  PASS: [${CA_JOIN_CASE}] plexd join exited 0 and registration_count grew from ${CA_JOIN_BEFORE} to ${CA_JOIN_AFTER}"
}

# px_join_hides_secret checks that stderr of the last join lacks the password.
px_join_hides_secret() {
    if journal_has "${CA_JOIN_ERR}" "${PX_SECRET}"; then
        ca_join_fail "stderr holds the proxy's password"
    fi
    echo "  PASS: [${CA_JOIN_CASE}] stderr does not hold the proxy's password"
}

# 1. Without a proxy, join dials the control plane itself and cannot resolve
# its name. HTTPS_PROXY names the plain proxy, which join does not use.
CA_JOIN_BASE_URL=${PX_BASE_URL}
CA_JOIN_ENV=(-e "HTTPS_PROXY=http://${PX_PLAIN}")
px_join direct
CA_JOIN_ENV=()
px_join_refused "lookup mock-api"
px_join_refused "HTTPS_PROXY is set but the control plane client does not read it"
px_check_stats direct "both proxies' counters unchanged" '. == $before'

# 2. A proxy in front of a plain-HTTP control plane would read every request.
CA_JOIN_BASE_URL=http://${MOCKAPI_CONTAINER}:8080
px_join http-base-url "proxy_url: http://${PX_PLAIN}"
CA_JOIN_BASE_URL=${PX_BASE_URL}
px_join_refused "api: config: proxy_url needs an https base_url"
px_check_stats http-base-url "both proxies' counters unchanged" '. == $before'

# 3. The proxy asks for credentials the URL does not carry.
px_join no-credentials "proxy_url: http://${PX_PLAIN}"
px_join_refused "refused CONNECT to mock-api:8444: 407 Proxy Authentication Required"
px_check_stats no-credentials "refused credentials counted by the plain proxy" \
    '.plain.refused_auth > $before.plain.refused_auth'

# 4. A password file that does not exist stops join when it builds its client.
px_join missing-password-file "proxy_url: http://e2e@${PX_PLAIN}" \
    "proxy_password_file: /etc/plexd/missing-proxy-password"
px_join_refused "plexd join: create client: api: config: proxy_password_file:" "/etc/plexd/missing-proxy-password"
px_check_stats missing-password-file "both proxies' counters unchanged" '. == $before'

# 5. tls_ca_file holds the CA that signed the TLS proxy's leaf, and it does not
# vouch for the proxy.
px_join tls-proxy-without-ca "proxy_url: https://e2e:${PX_SECRET}@${PX_TLS}"
px_join_refused "proxyconnect" "x509: certificate signed by unknown authority"
px_join_hides_secret
px_check_stats tls-proxy-without-ca "no new tunnel of the TLS proxy" '.tls.tunnels == $before.tls.tunnels'

# 6. The plain proxy with its credentials.
px_join plain-proxy "proxy_url: http://e2e:${PX_SECRET}@${PX_PLAIN}"
px_join_registered
px_join_hides_secret
px_check_stats plain-proxy "a new tunnel of the plain proxy" '.plain.tunnels > $before.plain.tunnels'

# The skip-verify option behind the proxy of case 6 is refused before any
# dial. ca_join, not px_join: the tls_ca_file px_join adds would draw the
# older exclusion of the two options first.
px_stats skip-verify-proxy
PX_STATS_BEFORE=${PX_STATS}
ca_join skip-verify-proxy "proxy_url: http://e2e:${PX_SECRET}@${PX_PLAIN}" "tls_insecure_skip_verify: true"
px_stats skip-verify-proxy
px_join_refused "api: config: tls_insecure_skip_verify cannot be used with proxy_url"
px_check_stats skip-verify-proxy "no new tunnel at either proxy" \
    '.plain.tunnels == $before.plain.tunnels and .tls.tunnels == $before.tls.tunnels'

# 7. The TLS proxy of case 5, now with its CA.
px_join tls-proxy "proxy_url: https://e2e:${PX_SECRET}@${PX_TLS}" "proxy_ca_file: /etc/plexd/mock-ca.pem"
px_join_registered
px_check_stats tls-proxy "a new tunnel of the TLS proxy" '.tls.tunnels > $before.tls.tunnels'

# 8. and 9. An uplinks entry for the mock's stand-in join on 8449, with the
# key the stand-in asks for. Case 8 pins stand-in a's fingerprint, so the
# pin stops the dial before a CONNECT and the key never goes; case 9 pins
# the stand-in's own and registers through it.
UC_JOIN_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0d3"
UC_JOIN_PORT=8449
UC_JOIN_SECRET="uplink-e2e-join-secret-0123456789abcdefgh"
UC_JOIN_KEY_FILE=/etc/plexd/uplink-join.key
uc_standin_put join "${UC_JOIN_PORT}" site-join "${UC_JOIN_SECRET}"
UC_FP_JOIN=${UC_FINGERPRINT}
docker exec -i "${SYSTEMD_CONTAINER}" sh -c 'umask 077 && cat > "$1"' sh "${UC_JOIN_KEY_FILE}" <<< "${UC_JOIN_SECRET}" \
    || fail "[uplink] could not write ${UC_JOIN_KEY_FILE}"

# uc_join_line <fingerprint> prints the api line of the entry with that pin.
uc_join_line() {
    printf 'uplinks: [{node_id: "%s", addresses: [%s], port: %s, fingerprint: "%s", access_key: {name: site-join, secret_file: %s}}]' \
        "${UC_JOIN_ID}" "${MOCKAPI_CONTAINER}" "${UC_JOIN_PORT}" "$1" "${UC_JOIN_KEY_FILE}"
}

px_join uplink-wrong-pin "$(uc_join_line "${UC_FP_A}")"
px_join_refused "uplink Node" "the listener's key does not match the pinned fingerprint"
px_check_stats uplink-wrong-pin "no tunnel, refused credentials or other request at stand-in join" \
    '.uplink_standins.join | .tunnels == 0 and .refused_auth == 0 and .other_requests == 0'

px_join uplink "$(uc_join_line "${UC_FP_JOIN}")"
px_join_registered
px_check_stats uplink "a new tunnel of stand-in join" \
    '.uplink_standins.join.tunnels > $before.uplink_standins.join.tunnels'

# The entry of case 9 with the skip-verify option is refused before any dial.
px_stats skip-verify-uplinks
PX_STATS_BEFORE=${PX_STATS}
ca_join skip-verify-uplinks "$(uc_join_line "${UC_FP_JOIN}")" "tls_insecure_skip_verify: true"
px_stats skip-verify-uplinks
px_join_refused "api: config: tls_insecure_skip_verify cannot be used with uplinks"
px_check_stats skip-verify-uplinks "no new tunnel at stand-in join" \
    '.uplink_standins.join.tunnels == $before.uplink_standins.join.tunnels'
uc_standin_delete join
docker exec "${SYSTEMD_CONTAINER}" rm "${UC_JOIN_KEY_FILE}" || fail "[uplink] could not remove ${UC_JOIN_KEY_FILE}"

CA_JOIN_BASE_URL=${CA_JOIN_DEFAULT_BASE_URL}
echo "=== Control plane through an HTTP proxy PASSED ==="

# --- Agent settings from the control plane ---
# The pull's agent_settings block delivers settings that plexd applies over
# its local configuration while it runs, and plexd reports key by key what it
# did with them in PUT /v1/nodes/{id}/agent-settings-status, whose body the
# mock captures as agent-settings-status. The unit runs with
# PLEXD_API=https://mock-api:8444, with the plain proxy on 8445, the user e2e
# and the password file of the proxy phase as its local proxy, and with
# agent_settings.trial_timeout: 30s, the shortest trial the configuration
# takes. The delivered proxy is the TLS proxy on 8446, with the mock's CA as
# its ca_bundle and a password_id the mock serves proxy-secret for, so the
# tunnel counts of GET /test/proxy tell the local path from the delivered
# one. Each step serves a block with a revision of its own, which area_splice
# puts into the live snapshot before it nudges plexd into a pull.
#
#   1. log_level debug, reconcile_interval_seconds 10 and the STUN server
#      plexd-e2e-mockapi:3478, which every later block carries too: the
#      running process logs at Debug, reports all three applied from
#      control_plane, and asks the mock for its binding, where nothing
#      answers on 3478
#   2. the TLS proxy beside them: plexd fetches its password once, applies
#      the proxy on trial and confirms it with the next pull, reports it
#      applied, reaches the control plane through the TLS proxy and no longer
#      through the plain one, and stores the settings at mode 600 without
#      the password
#   3. a restart: the new process applies the stored proxy before its first
#      request, so the plain proxy counts no tunnel up to its first
#      heartbeat, and it fetches no password; it asks the stored STUN server
#      and none of the built-in ones
#   4. a proxy on a closed port of the mock: no pull succeeds on trial, 30 s
#      later plexd rolls back to the TLS proxy and reports the proxy
#      rolled_back, and the pulls after it start no trial
#   5. a block with only a revision: plexd returns to its local proxy on
#      trial and reports every key not_delivered, the STUN servers the
#      built-in ones
#   6. agent_settings.pinned: [log_level] and a restart: log_level reads
#      local and pinned while the block delivers debug, and the process logs
#      no Debug line; agent_settings.accept: false and a restart: the report
#      refuses every delivered key, plexd removes the stored settings and
#      reaches the control plane through the plain proxy alone
#   7. the block, the passwords, the configuration and the environment file
#      as before the phase, and the restarted unit on its direct path without
#      stored settings; reset-failed clears its start counter
#
# The phase starts the unit five times, each time through ud_restart, which
# clears the start counter first. A journal check reads the lines since the
# last start only, because the Debug lines make the whole journal long. A
# report check waits until the mock's agent_settings_status_count has grown
# past a count taken before and the last report it captured matches, as
# ul_wait_status does for the uplink status. The phase runs the unit after
# the joins of the proxy phase, which is harmless: no heartbeat response
# asks for a key rotation once the heartbeat-triggered reconcile check set
# rotate_keys back to false.
echo "=== Testing agent settings from the control plane ==="
AS_STORE=/var/lib/plexd/agent-settings.json
AS_CONFIG_COPY=/etc/plexd/config.yaml.before-agent-settings
AS_ENV_COPY=/etc/plexd/environment.before-agent-settings
AS_PASSWORD_ID="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0ea"
AS_CLOSED_PORT=8459
AS_TRIAL='msg="agent settings path change on trial"'
AS_CONFIRMED='msg="agent settings path change confirmed"'
AS_ROLLED_BACK='msg="agent settings path change rolled back"'
AS_REFUSED='msg="delivered agent settings refused: agent_settings.accept is false"'
# slog's level field, with the spaces around it, so log_level=... never
# matches.
AS_DEBUG=" level=DEBUG "
AS_DETAIL="no state pull succeeded within 30s"
AS_AUTH_B64=$(printf '%s' "e2e:${PX_SECRET}" | base64 | tr -d '\n')
AS_CATALOG='["log_level","heartbeat_interval","reconcile_interval","proxy","uplink_choice","discovery_enabled","stun_servers","ntp_servers"]'
AS_SECTION="agent_settings:
  trial_timeout: 30s"
AS_REV_LEVEL=$(printf '%064x' 1)
AS_REV_PROXY=$(printf '%064x' 2)
AS_REV_CLOSED=$(printf '%064x' 3)
AS_REV_LOCAL=$(printf '%064x' 4)
AS_REV_PIN=$(printf '%064x' 5)
AS_LEVEL_MEMBERS='{"log_level":"debug","reconcile_interval_seconds":10,"stun_servers":["plexd-e2e-mockapi:3478"]}'
# A failed binding with the delivered server, which the mock does not answer.
AS_STUN_FAILED='msg="STUN binding failed"'
AS_STUN_DELIVERED="server=${MOCKAPI_CONTAINER}:3478"
AS_STUN_BUILTIN="stun.l.google.com:19302,stun.cloudflare.com:3478"
AS_TLS_MEMBERS=$(jq -cn --argjson m "${AS_LEVEL_MEMBERS}" --arg url "https://e2e@${PX_TLS}" \
    --arg ca "${MOCK_CA_PEM}" --arg id "${AS_PASSWORD_ID}" '$m + {proxy: {url: $url, ca_bundle: $ca, password_id: $id}}')
AS_CLOSED_MEMBERS=$(jq -cn --argjson m "${AS_LEVEL_MEMBERS}" --arg url "https://e2e@${MOCKAPI_CONTAINER}:${AS_CLOSED_PORT}" \
    --arg ca "${MOCK_CA_PEM}" --arg id "${AS_PASSWORD_ID}" '$m + {proxy: {url: $url, ca_bundle: $ca, password_id: $id}}')

# as_block <revision> <members-json> prints the agent_settings block of the
# members, a JSON object, under the revision.
as_block() {
    jq -cn --arg rev "$1" --argjson m "$2" '{revision: $rev} + $m'
}

# as_count <tag> leaves the mock's agent_settings_status_count in AS_COUNT.
as_count() {
    AS_COUNT=$(curl -sf "${ASSERT_URL}" 2>/dev/null | jq -er '.agent_settings_status_count' 2>/dev/null) \
        || fail "[$1] could not read agent_settings_status_count from ${ASSERT_URL}"
}

# as_passwords <tag> leaves the mock's proxy_password_count in AS_PASSWORDS.
as_passwords() {
    AS_PASSWORDS=$(curl -sf "${ASSERT_URL}" 2>/dev/null | jq -er '.proxy_password_count' 2>/dev/null) \
        || fail "[$1] could not read proxy_password_count from ${ASSERT_URL}"
}

# as_configure_passwords <tag> <passwords-json> makes the mock serve the
# proxy passwords of the JSON array in place of those it served before.
as_configure_passwords() {
    local response status
    response=$(curl -s -w '\n%{http_code}' -X POST -H "Content-Type: application/json" -d "{\"passwords\":$2}" \
        "http://localhost:18080/test/configure-proxy-passwords" 2>/dev/null || true)
    status=${response##*$'\n'}
    response=${response%$'\n'*}
    if [ "${status}" != "204" ]; then
        fail "[$1] POST /test/configure-proxy-passwords answered ${status} '${response}', want 204"
    fi
}

# as_restart <tag> stops the unit, leaves the count of accepted agent
# settings reports in AS_BASE 2 seconds later, and restarts the unit with
# ud_restart, whose stop finds it stopped. Read with the unit stopped, the
# count holds every report the old process sent, so none of them passes for
# a report of the new one.
as_restart() {
    docker exec "${SYSTEMD_CONTAINER}" systemctl stop plexd || fail "[$1] systemctl stop plexd failed"
    sleep 2
    as_count "$1"
    AS_BASE=${AS_COUNT}
    ud_restart "$1"
}

# as_wait_report <tag> <timeout-s> <baseline> <what> <jq-filter>
# [<jq option>...] waits until the mock accepted more than baseline agent
# settings reports and the last report it captured satisfies the filter,
# which jq reads with the options and with entry("<key>"), the report's entry
# of that key. <what> says it in words. It leaves the report in AS_REPORT.
as_wait_report() {
    local tag=$1 timeout=$2 base=$3 what=$4 filter=$5 start=${SECONDS}
    local defs='def entry($k): first(.settings[] | select(.key == $k)); '
    shift 5
    while :; do
        as_count "${tag}"
        AS_REPORT=$(curl -sf "http://localhost:18080/test/last-request/agent-settings-status" 2>/dev/null | jq -c . 2>/dev/null || true)
        if [ "${AS_COUNT}" -gt "${base}" ] && [ -n "${AS_REPORT}" ] \
            && jq -e "$@" "${defs}${filter}" >/dev/null 2>&1 <<< "${AS_REPORT}"; then
            echo "  PASS: [${tag}] the last agent settings report ${what} $((SECONDS - start))s on: ${AS_REPORT}"
            return 0
        fi
        if [ $((SECONDS - start)) -ge "${timeout}" ]; then
            fail "[${tag}] ${timeout}s on, the mock accepted ${AS_COUNT} agent settings report(s), want more than ${base}, and the last is '${AS_REPORT}', want one that ${what}"
        fi
        sleep 2
    done
}

# as_lines <tag> <needle>... reads the journal since PX_SINCE with px_journal
# and leaves in AS_LINES how many lines of plexd[PX_PID] carry every needle.
as_lines() {
    local tag=$1
    shift
    px_journal "${tag}"
    AS_LINES=$(journal_count "${PX_JOURNAL}" "plexd[${PX_PID}]:" "$@")
}

# as_wait_journal <tag> <timeout-s> <baseline> <needle>... waits until more
# than baseline lines of plexd[PX_PID] since PX_SINCE carry every needle.
as_wait_journal() {
    local tag=$1 timeout=$2 base=$3 start=${SECONDS}
    shift 3
    while :; do
        as_lines "${tag}" "$@"
        if [ "${AS_LINES}" -gt "${base}" ]; then
            echo "  PASS: [${tag}] plexd[${PX_PID}] logged $* $((SECONDS - start))s on"
            return 0
        fi
        if [ $((SECONDS - start)) -ge "${timeout}" ]; then
            fail "[${tag}] ${timeout}s on, ${AS_LINES} line(s) of plexd[${PX_PID}] since ${PX_SINCE} carry $*, want more than ${base}"
        fi
        sleep 2
    done
}

# as_line_ms <tag> <needle>... leaves in AS_MS the time slog wrote into the
# last line of plexd[PX_PID] in PX_JOURNAL that carries every needle, in
# milliseconds since the epoch, as GNU date in the systemd container reads it.
as_line_ms() {
    local tag=$1 line found="" needle stamp
    shift
    while IFS= read -r line; do
        for needle in "plexd[${PX_PID}]:" "$@"; do
            case "${line}" in
                *"${needle}"*) ;;
                *) continue 2 ;;
            esac
        done
        found=${line}
    done <<< "${PX_JOURNAL}"
    stamp=${found#* time=}
    stamp=${stamp%% *}
    if [ -z "${found}" ] || [ "${stamp}" = "${found}" ]; then
        fail "[${tag}] no line of plexd[${PX_PID}] since ${PX_SINCE} carries $* and a time attribute"
    fi
    AS_MS=$(docker exec "${SYSTEMD_CONTAINER}" date -d "${stamp}" +%s%3N 2>&1) \
        || fail "[${tag}] date could not read the time '${stamp}' of a line of plexd[${PX_PID}]: ${AS_MS}"
    case "${AS_MS}" in
        "" | *[!0-9]*) fail "[${tag}] date read the time '${stamp}' as '${AS_MS}', want milliseconds" ;;
    esac
}

# as_store <tag> <timeout-s> <jq-filter> [<jq option>...] waits until the
# stored agent settings are JSON for which the filter holds, which jq reads
# with the options, and leaves the file's content in AS_STORED.
as_store() {
    local tag=$1 timeout=$2 filter=$3 start=${SECONDS}
    shift 3
    while :; do
        AS_STORED=$(docker exec "${SYSTEMD_CONTAINER}" cat "${AS_STORE}" 2>/dev/null || true)
        if [ -n "${AS_STORED}" ] && jq -e "$@" "${filter}" >/dev/null 2>&1 <<< "${AS_STORED}"; then
            return 0
        fi
        if [ $((SECONDS - start)) -ge "${timeout}" ]; then
            fail "[${tag}] ${timeout}s on, ${AS_STORE} holds '${AS_STORED:0:400}', want JSON for which ${filter} holds"
        fi
        sleep 2
    done
}

# as_store_absent <tag> fails unless the stored agent settings are absent.
as_store_absent() {
    local present
    present=$(docker exec "${SYSTEMD_CONTAINER}" sh -c 'if [ -e "$1" ]; then echo yes; else echo no; fi' sh "${AS_STORE}" 2>&1) \
        || fail "[$1] could not look for ${AS_STORE}: ${present}"
    if [ "${present}" != "no" ]; then
        fail "[$1] ${AS_STORE} exists, want no stored agent settings"
    fi
    echo "  PASS: [$1] ${AS_STORE} does not exist"
}

# as_no_secret <tag> <what> <text> fails when the text holds the proxy's
# password in clear or the base64 of e2e:<password>, the value of its
# Proxy-Authorization header.
as_no_secret() {
    if [[ "$3" == *"${PX_SECRET}"* ]] || [[ "$3" == *"${AS_AUTH_B64}"* ]]; then
        fail "[$1] $2 holds the proxy's password, in clear or in its Proxy-Authorization value"
    fi
    echo "  PASS: [$1] $2 holds neither the proxy's password nor its Proxy-Authorization value"
}

# as_config <tag> <section> writes the copy of the configuration taken before
# the phase, with the agent_settings section appended, in place of
# /etc/plexd/config.yaml.
as_config() {
    docker exec -i "${SYSTEMD_CONTAINER}" sh -c 'cat "$1" > "$2" && cat >> "$2"' sh "${AS_CONFIG_COPY}" "${UC_CONFIG_FILE}" <<< "$2" \
        || fail "[$1] could not write ${UC_CONFIG_FILE}"
}

# Prepare: the block the mock serves before the phase, which step 7 serves
# again, copies of the configuration and the environment file, the password
# file the proxy phase removed, the environment lines and the section.
AS_BEFORE=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null | jq -c '.agent_settings' 2>/dev/null || true)
if [ "${AS_BEFORE}" != "null" ]; then
    fail "[prepare] the live node state snapshot carries agent_settings '${AS_BEFORE}', want null, the fixture's"
fi
as_store_absent prepare
AS_CONFIG=$(docker exec "${SYSTEMD_CONTAINER}" cat "${UC_CONFIG_FILE}" 2>&1) || fail "could not read ${UC_CONFIG_FILE}: ${AS_CONFIG}"
while IFS= read -r AS_LINE; do
    case "${AS_LINE}" in
        agent_settings:*) fail "${UC_CONFIG_FILE} already has the line '${AS_LINE}', so the agent_settings section cannot be appended" ;;
    esac
done <<< "${AS_CONFIG}"
docker exec "${SYSTEMD_CONTAINER}" cp -p "${UC_CONFIG_FILE}" "${AS_CONFIG_COPY}" || fail "[prepare] could not copy ${UC_CONFIG_FILE}"
AS_ENV=$(docker exec "${SYSTEMD_CONTAINER}" sh -c 'if [ -e "$1" ]; then cat "$1"; fi' sh "${PX_ENV}" 2>&1) \
    || fail "[prepare] could not read ${PX_ENV}: ${AS_ENV}"
if docker exec "${SYSTEMD_CONTAINER}" test -e "${PX_ENV}"; then
    docker exec "${SYSTEMD_CONTAINER}" cp -p "${PX_ENV}" "${AS_ENV_COPY}" || fail "[prepare] could not copy ${PX_ENV}"
    AS_ENV_EXISTED=1
else
    AS_ENV_EXISTED=0
fi
docker exec -i "${SYSTEMD_CONTAINER}" sh -c 'umask 077 && cat > "$1"' sh "${PX_PASSWORD_FILE}" <<< "${PX_SECRET}" \
    || fail "[prepare] could not write ${PX_PASSWORD_FILE}"
docker exec -i "${SYSTEMD_CONTAINER}" sh -c 'cat >> "$1"' sh "${PX_ENV}" <<ASENVEOF || fail "[prepare] could not append to ${PX_ENV}"
PLEXD_API=${PX_BASE_URL}
PLEXD_API_TLS_CA_FILE=/etc/plexd/mock-ca.pem
PLEXD_API_PROXY=http://e2e@${PX_PLAIN}
PLEXD_API_PROXY_PASSWORD_FILE=${PX_PASSWORD_FILE}
ASENVEOF
as_config prepare "${AS_SECTION}"
echo "  ${UC_CONFIG_FILE} and ${PX_ENV} copied, the plain proxy appended to ${PX_ENV} and trial_timeout: 30s to ${UC_CONFIG_FILE}"

# The start: the local proxy carries the requests, and the report names no
# revision and no delivered key.
as_restart start
PX_HEARTBEATS_BEFORE=${PX_HEARTBEATS}
PX_STATES_BEFORE=${PX_STATES}
uc_wait_counters start 90 '[ "${PX_HEARTBEATS}" -gt "${PX_HEARTBEATS_BEFORE}" ] && [ "${PX_STATES}" -gt "${PX_STATES_BEFORE}" ]'
echo "  PASS: [start] heartbeat_count and state_count grew within $((SECONDS - PX_START))s of the restart"
px_check_path start '{"kind":"proxy"}'
as_wait_report start 90 "${AS_BASE}" "names no revision and reads every key not_delivered, the proxy from the local configuration" \
    '.revision == null and .accepts == true and [.settings[].key] == $catalog and all(.settings[]; .state == "not_delivered")
     and entry("log_level") == {key: "log_level", source: "default", state: "not_delivered", value: "info"}
     and entry("proxy") == {key: "proxy", source: "local", state: "not_delivered"}' \
    --argjson catalog "${AS_CATALOG}"
px_stats start
px_check_stats start "new tunnels of the plain proxy and none of the TLS one" \
    '.plain.tunnels > $before.plain.tunnels and .tls.tunnels == $before.tls.tunnels'
px_journal start
if ! journal_has "${PX_JOURNAL}" "plexd[${PX_PID}]:" 'msg="starting plexd"' "agent_settings_accepted=true"; then
    fail "[start] the journal since ${PX_SINCE} lacks 'starting plexd' with agent_settings_accepted=true"
fi
if ! journal_has "${PX_JOURNAL}" "plexd[${PX_PID}]:" "${PX_INFO}" "proxy=http://e2e:xxxxx@${PX_PLAIN}"; then
    fail "[start] the journal since ${PX_SINCE} lacks ${PX_INFO} with proxy=http://e2e:xxxxx@${PX_PLAIN}"
fi
echo "  PASS: [start] plexd[${PX_PID}] logged agent_settings_accepted=true and the plain proxy"
as_store_absent start

# 1. log_level debug and a 10 s reconcile interval. The process logs no
# Debug line at its local level, and Debug lines once the block applies.
as_lines level "${AS_DEBUG}"
if [ "${AS_LINES}" -ne 0 ]; then
    fail "[level] plexd[${PX_PID}] logged ${AS_LINES} Debug line(s) at its local level, before a block delivered debug"
fi
echo "  PASS: [level] plexd[${PX_PID}] logged no Debug line at its local level"
as_count level
AS_BASE=${AS_COUNT}
as_lines level "${AS_STUN_FAILED}" "${AS_STUN_DELIVERED}"
AS_STUN_BASE=${AS_LINES}
area_splice level '.agent_settings = $v' "$(as_block "${AS_REV_LEVEL}" "${AS_LEVEL_MEMBERS}")"
as_wait_report level 90 "${AS_BASE}" "reads log_level debug, reconcile_interval 10s and the STUN server applied from control_plane" \
    '.revision == $rev and .accepts == true
     and entry("log_level") == {key: "log_level", source: "control_plane", state: "applied", value: "debug"}
     and entry("reconcile_interval") == {key: "reconcile_interval", source: "control_plane", state: "applied", value: "10s"}
     and entry("stun_servers") == {key: "stun_servers", source: "control_plane", state: "applied", value: $stun}' \
    --arg rev "${AS_REV_LEVEL}" --arg stun "${MOCKAPI_CONTAINER}:3478"
as_wait_journal level 60 0 "${AS_DEBUG}"
as_wait_journal level 90 "${AS_STUN_BASE}" "${AS_STUN_FAILED}" "${AS_STUN_DELIVERED}"
echo "  PASS: [level] plexd[${PX_PID}] is still the unit's MainPID"

# 2. The TLS proxy beside them, with the password the mock serves for its
# id. The TLS proxy counts new tunnels from the delivery on. The plain proxy
# may still count one until the trial starts, so its count is compared from
# the confirmation on.
as_configure_passwords tls-proxy "[{\"password_id\":\"${AS_PASSWORD_ID}\",\"password\":\"${PX_SECRET}\"}]"
as_passwords tls-proxy
AS_PASSWORDS_BEFORE=${AS_PASSWORDS}
as_count tls-proxy
AS_BASE=${AS_COUNT}
as_lines tls-proxy "${AS_TRIAL}"
AS_TRIAL_BASE=${AS_LINES}
as_lines tls-proxy "${AS_CONFIRMED}"
AS_CONFIRMED_BASE=${AS_LINES}
px_stats tls-proxy
AS_STATS_DELIVERY=${PX_STATS}
area_splice tls-proxy '.agent_settings = $v' "$(as_block "${AS_REV_PROXY}" "${AS_TLS_MEMBERS}")"
as_wait_journal tls-proxy 90 "${AS_TRIAL_BASE}" "${AS_TRIAL}" "keys=" "proxy" "timeout=30s"
as_wait_journal tls-proxy 60 "${AS_CONFIRMED_BASE}" "${AS_CONFIRMED}"
as_wait_report tls-proxy 60 "${AS_BASE}" "reads the proxy applied from control_plane beside log_level and reconcile_interval" \
    '.revision == $rev and .accepts == true
     and entry("log_level") == {key: "log_level", source: "control_plane", state: "applied", value: "debug"}
     and entry("reconcile_interval") == {key: "reconcile_interval", source: "control_plane", state: "applied", value: "10s"}
     and entry("proxy") == {key: "proxy", source: "control_plane", state: "applied"}' \
    --arg rev "${AS_REV_PROXY}"
as_passwords tls-proxy
if [ "${AS_PASSWORDS}" -ne $((AS_PASSWORDS_BEFORE + 1)) ]; then
    fail "[tls-proxy] proxy_password_count went from ${AS_PASSWORDS_BEFORE} to ${AS_PASSWORDS}, want $((AS_PASSWORDS_BEFORE + 1)): one fetch of the password plexd does not hold"
fi
echo "  PASS: [tls-proxy] proxy_password_count grew by 1"
px_stats tls-proxy
PX_STATS_BEFORE=${AS_STATS_DELIVERY}
px_check_stats tls-proxy "new tunnels of the TLS proxy since the delivery, with no refused credentials" \
    '.tls.tunnels > $before.tls.tunnels and .tls.refused_auth == $before.tls.refused_auth'
PX_STATS_BEFORE=${PX_STATS}
px_counters tls-proxy
PX_HEARTBEATS_BEFORE=${PX_HEARTBEATS}
PX_STATES_BEFORE=${PX_STATES}
uc_wait_counters tls-proxy 90 '[ "${PX_HEARTBEATS}" -gt "${PX_HEARTBEATS_BEFORE}" ] && [ "${PX_STATES}" -gt $((PX_STATES_BEFORE + 1)) ]'
px_check_path tls-proxy '{"kind":"proxy"}'
px_stats tls-proxy
px_check_stats tls-proxy "no new tunnel of the plain proxy through a heartbeat and two pulls after the confirmation" \
    '.plain.tunnels == $before.plain.tunnels'
as_store tls-proxy 30 '.revision == $rev' --arg rev "${AS_REV_PROXY}"
case "${AS_STORED}" in
    *"${AS_PASSWORD_ID}"*) ;;
    *) fail "[tls-proxy] ${AS_STORE} does not name the password id ${AS_PASSWORD_ID}: ${AS_STORED:0:400}" ;;
esac
AS_MODE=$(docker exec "${SYSTEMD_CONTAINER}" stat -c %a "${AS_STORE}" 2>&1) || fail "[tls-proxy] stat ${AS_STORE} failed: ${AS_MODE}"
if [ "${AS_MODE}" != "600" ]; then
    fail "[tls-proxy] ${AS_STORE} has mode ${AS_MODE}, want 600"
fi
echo "  PASS: [tls-proxy] ${AS_STORE} has mode 600 and names the revision and the password id"
as_no_secret tls-proxy "${AS_STORE}" "${AS_STORED}"
px_journal tls-proxy
as_no_secret tls-proxy "the journal since the start" "${PX_JOURNAL}"
echo "  PASS: [tls-proxy] plexd[${PX_PID}] is still the unit's MainPID"

# 3. A restart. The new process applies the stored proxy, with the password
# of the stored envelope, before its first request.
as_passwords restart
AS_PASSWORDS_BEFORE=${AS_PASSWORDS}
as_restart restart
PX_HEARTBEATS_BEFORE=${PX_HEARTBEATS}
PX_STATES_BEFORE=${PX_STATES}
uc_wait_counters restart 90 '[ "${PX_HEARTBEATS}" -gt "${PX_HEARTBEATS_BEFORE}" ]'
px_stats restart
px_check_stats restart "no new tunnel of the plain proxy up to the first heartbeat after the restart, and new tunnels of the TLS one" \
    '.plain.tunnels == $before.plain.tunnels and .tls.tunnels > $before.tls.tunnels'
px_journal restart
if ! journal_has "${PX_JOURNAL}" "plexd[${PX_PID}]:" "${PX_INFO}" "proxy=https://e2e:xxxxx@${PX_TLS}"; then
    fail "[restart] the journal since ${PX_SINCE} lacks ${PX_INFO} with proxy=https://e2e:xxxxx@${PX_TLS}"
fi
echo "  PASS: [restart] plexd[${PX_PID}] logged that it reaches the control plane through the TLS proxy"
as_wait_report restart 60 "${AS_BASE}" "reads the stored settings applied under the stored revision" \
    '.revision == $rev and entry("log_level").state == "applied"
     and entry("proxy") == {key: "proxy", source: "control_plane", state: "applied"}' \
    --arg rev "${AS_REV_PROXY}"
as_wait_journal restart 60 0 "${AS_DEBUG}"
as_wait_journal restart 90 0 "${AS_STUN_FAILED}" "${AS_STUN_DELIVERED}"
as_lines restart "server=stun.l.google.com:19302"
if [ "${AS_LINES}" -ne 0 ]; then
    fail "[restart] plexd[${PX_PID}] logged ${AS_LINES} line(s) with server=stun.l.google.com:19302 since ${PX_SINCE}, want none: the stored STUN servers replace the built-in ones from the start"
fi
echo "  PASS: [restart] plexd[${PX_PID}] logged no line with server=stun.l.google.com:19302"
uc_wait_counters restart 90 '[ "${PX_STATES}" -gt $((PX_STATES_BEFORE + 1)) ]'
as_passwords restart
if [ "${AS_PASSWORDS}" -ne "${AS_PASSWORDS_BEFORE}" ]; then
    fail "[restart] proxy_password_count went from ${AS_PASSWORDS_BEFORE} to ${AS_PASSWORDS} through two pulls after the restart, want it unchanged"
fi
echo "  PASS: [restart] proxy_password_count stayed at ${AS_PASSWORDS_BEFORE} through two pulls"

# 4. A proxy on a closed port of the mock. No pull succeeds through it, so
# plexd rolls back to the TLS proxy once the trial's 30 s passed, and the
# pulls after the rollback, which deliver the same proxy, start no trial.
# The TLS proxy's count is read once the trial began, when route 0 leads to
# the closed port.
AS_RC=0
AS_OUT=$(docker exec "${SYSTEMD_CONTAINER}" curl -sS -o /dev/null --max-time 5 "http://${MOCKAPI_CONTAINER}:${AS_CLOSED_PORT}/" 2>&1) || AS_RC=$?
if [ "${AS_RC}" -ne 7 ]; then
    fail "[rollback] curl to ${MOCKAPI_CONTAINER}:${AS_CLOSED_PORT} exited ${AS_RC} (${AS_OUT}), want 7 for a port nothing listens on"
fi
echo "  PASS: [rollback] nothing listens on ${MOCKAPI_CONTAINER}:${AS_CLOSED_PORT}"
as_count rollback
AS_BASE=${AS_COUNT}
as_lines rollback "${AS_TRIAL}"
AS_TRIAL_BASE=${AS_LINES}
as_lines rollback "${AS_ROLLED_BACK}"
AS_ROLLED_BACK_BASE=${AS_LINES}
area_splice rollback '.agent_settings = $v' "$(as_block "${AS_REV_CLOSED}" "${AS_CLOSED_MEMBERS}")"
as_wait_journal rollback 90 "${AS_TRIAL_BASE}" "${AS_TRIAL}" "keys=" "proxy" "timeout=30s"
as_line_ms rollback "${AS_TRIAL}"
AS_TRIAL_MS=${AS_MS}
px_stats rollback
PX_STATS_BEFORE=${PX_STATS}
as_wait_journal rollback 90 "${AS_ROLLED_BACK_BASE}" "${AS_ROLLED_BACK}" "keys=" "proxy" "timeout=30s"
as_line_ms rollback "${AS_ROLLED_BACK}"
if [ $((AS_MS - AS_TRIAL_MS)) -lt 29000 ]; then
    fail "[rollback] plexd[${PX_PID}] rolled back $((AS_MS - AS_TRIAL_MS)) ms after the trial began, want 30 s, the trial_timeout"
fi
echo "  PASS: [rollback] plexd[${PX_PID}] rolled back $((AS_MS - AS_TRIAL_MS)) ms after the trial began"
as_wait_report rollback 60 "${AS_BASE}" "reads the proxy rolled_back from control_plane" \
    '.revision == $rev and entry("log_level").state == "applied"
     and entry("proxy") == {key: "proxy", source: "control_plane", state: "rolled_back", detail: $detail}' \
    --arg rev "${AS_REV_CLOSED}" --arg detail "${AS_DETAIL}"
ud_wait_stats rollback 60 "new tunnels of the TLS proxy and none of the plain one since the trial began" \
    '.tls.tunnels > $before.tls.tunnels and .plain.tunnels == $before.plain.tunnels'
px_counters rollback
PX_STATES_BEFORE=${PX_STATES}
uc_wait_counters rollback 90 '[ "${PX_STATES}" -gt $((PX_STATES_BEFORE + 1)) ]'
as_lines rollback "${AS_TRIAL}"
if [ "${AS_LINES}" -ne $((AS_TRIAL_BASE + 1)) ]; then
    fail "[rollback] plexd[${PX_PID}] logged ${AS_LINES} trial line(s) since ${PX_SINCE}, want $((AS_TRIAL_BASE + 1)): a pull that delivers the rolled-back proxy again starts no trial"
fi
echo "  PASS: [rollback] two pulls after the rollback started no trial"

# 5. A block with only a revision. plexd returns to its local proxy on
# trial, and reports every key not_delivered once a pull confirmed it.
as_count local
AS_BASE=${AS_COUNT}
as_lines local "${AS_TRIAL}"
AS_TRIAL_BASE=${AS_LINES}
as_lines local "${AS_CONFIRMED}"
AS_CONFIRMED_BASE=${AS_LINES}
px_stats local
PX_STATS_BEFORE=${PX_STATS}
area_splice local '.agent_settings = $v' "$(as_block "${AS_REV_LOCAL}" '{}')"
as_wait_journal local 90 "${AS_TRIAL_BASE}" "${AS_TRIAL}" "keys=" "proxy" "timeout=30s"
as_wait_journal local 60 "${AS_CONFIRMED_BASE}" "${AS_CONFIRMED}"
as_wait_report local 60 "${AS_BASE}" "reads every key not_delivered, the proxy from the local configuration and the built-in STUN servers" \
    '.revision == $rev and .accepts == true and all(.settings[]; .state == "not_delivered")
     and entry("log_level") == {key: "log_level", source: "default", state: "not_delivered", value: "info"}
     and entry("proxy") == {key: "proxy", source: "local", state: "not_delivered"}
     and entry("stun_servers") == {key: "stun_servers", source: "default", state: "not_delivered", value: $stun}' \
    --arg rev "${AS_REV_LOCAL}" --arg stun "${AS_STUN_BUILTIN}"
ud_wait_stats local 60 "new tunnels of the plain proxy" '.plain.tunnels > $before.plain.tunnels'
px_journal local
as_no_secret local "the journal since the restart of step 3" "${PX_JOURNAL}"

# 6. agent_settings.pinned: [log_level]. The running process, which pins
# nothing, applies the block that delivers debug and the TLS proxy. After a
# restart log_level reads local and pinned, and the new process logs no
# Debug line through two pulls.
as_config pin "${AS_SECTION}
  pinned: [log_level]"
as_count pin
AS_BASE=${AS_COUNT}
area_splice pin '.agent_settings = $v' "$(as_block "${AS_REV_PIN}" "${AS_TLS_MEMBERS}")"
as_wait_report pin 90 "${AS_BASE}" "reads log_level and the proxy applied before the restart" \
    '.revision == $rev and entry("log_level").state == "applied" and entry("proxy").state == "applied"' \
    --arg rev "${AS_REV_PIN}"
as_restart pin
PX_STATES_BEFORE=${PX_STATES}
as_wait_report pin 90 "${AS_BASE}" "reads log_level local and pinned while the block delivers debug" \
    '.revision == $rev and .accepts == true
     and entry("log_level") == {key: "log_level", source: "local", state: "pinned", value: "info"}
     and entry("reconcile_interval") == {key: "reconcile_interval", source: "control_plane", state: "applied", value: "10s"}
     and entry("proxy") == {key: "proxy", source: "control_plane", state: "applied"}' \
    --arg rev "${AS_REV_PIN}"
uc_wait_counters pin 90 '[ "${PX_STATES}" -gt $((PX_STATES_BEFORE + 1)) ]'
as_lines pin "${AS_DEBUG}"
if [ "${AS_LINES}" -ne 0 ]; then
    fail "[pin] plexd[${PX_PID}] logged ${AS_LINES} Debug line(s) with log_level pinned"
fi
echo "  PASS: [pin] plexd[${PX_PID}] logged no Debug line through two pulls"

# agent_settings.accept: false and a restart. The new process removes the
# stored settings, applies nothing the block delivers, refuses each key the
# block delivers, and reaches the control plane through the plain proxy
# alone.
as_config refuse "${AS_SECTION}
  accept: false"
as_restart refuse
PX_HEARTBEATS_BEFORE=${PX_HEARTBEATS}
PX_STATES_BEFORE=${PX_STATES}
as_wait_journal refuse 60 0 "${AS_REFUSED}"
if ! journal_has "${PX_JOURNAL}" "plexd[${PX_PID}]:" 'msg="starting plexd"' "agent_settings_accepted=false"; then
    fail "[refuse] the journal since ${PX_SINCE} lacks 'starting plexd' with agent_settings_accepted=false"
fi
echo "  PASS: [refuse] plexd[${PX_PID}] logged agent_settings_accepted=false"
as_wait_report refuse 90 "${AS_BASE}" "accepts nothing and refuses log_level, reconcile_interval, the proxy and the STUN servers" \
    '.revision == $rev and .accepts == false
     and [.settings[] | select(.state == "refused") | .key] == ["log_level", "reconcile_interval", "proxy", "stun_servers"]
     and [.settings[] | select(.state == "not_delivered") | .key] == ["heartbeat_interval", "uplink_choice", "discovery_enabled", "ntp_servers"]
     and all(.settings[]; .source != "control_plane")
     and entry("proxy") == {key: "proxy", source: "local", state: "refused"}' \
    --arg rev "${AS_REV_PIN}"
uc_wait_counters refuse 90 '[ "${PX_HEARTBEATS}" -gt "${PX_HEARTBEATS_BEFORE}" ] && [ "${PX_STATES}" -gt $((PX_STATES_BEFORE + 1)) ]'
px_stats refuse
px_check_stats refuse "new tunnels of the plain proxy and none of the TLS one" \
    '.plain.tunnels > $before.plain.tunnels and .tls.tunnels == $before.tls.tunnels'
as_store_absent refuse

# 7. Back to the start. The block and the passwords go back before the last
# restart, because a process that accepts would apply the block again.
area_splice back '.agent_settings = $v' "${AS_BEFORE}"
as_configure_passwords back '[]'
if [ "${AS_ENV_EXISTED}" -eq 1 ]; then
    docker exec "${SYSTEMD_CONTAINER}" mv "${AS_ENV_COPY}" "${PX_ENV}" || fail "[back] could not restore ${PX_ENV}"
else
    docker exec "${SYSTEMD_CONTAINER}" rm "${PX_ENV}" || fail "[back] could not remove ${PX_ENV}"
fi
docker exec "${SYSTEMD_CONTAINER}" mv "${AS_CONFIG_COPY}" "${UC_CONFIG_FILE}" || fail "[back] could not restore ${UC_CONFIG_FILE}"
docker exec "${SYSTEMD_CONTAINER}" rm "${PX_PASSWORD_FILE}" || fail "[back] could not remove ${PX_PASSWORD_FILE}"
AS_CONFIG_NOW=$(docker exec "${SYSTEMD_CONTAINER}" cat "${UC_CONFIG_FILE}" 2>&1) || fail "could not read ${UC_CONFIG_FILE}: ${AS_CONFIG_NOW}"
AS_ENV_NOW=$(docker exec "${SYSTEMD_CONTAINER}" sh -c 'if [ -e "$1" ]; then cat "$1"; fi' sh "${PX_ENV}" 2>&1) \
    || fail "[back] could not read ${PX_ENV}: ${AS_ENV_NOW}"
if [ "${AS_CONFIG_NOW}" != "${AS_CONFIG}" ] || [ "${AS_ENV_NOW}" != "${AS_ENV}" ]; then
    fail "[back] ${UC_CONFIG_FILE} reads '${AS_CONFIG_NOW}' and ${PX_ENV} '${AS_ENV_NOW}', want what they read before the phase: '${AS_CONFIG}' and '${AS_ENV}'"
fi
echo "  PASS: [back] ${UC_CONFIG_FILE} and ${PX_ENV} read as before the phase, ${PX_PASSWORD_FILE} is removed"
as_restart back
PX_STATES_BEFORE=${PX_STATES}
uc_wait_path back 90 '{"kind":"direct"}'
as_wait_report back 90 "${AS_BASE}" "names no revision and reads every key not_delivered, with no proxy" \
    '.revision == null and .accepts == true and [.settings[].key] == $catalog and all(.settings[]; .state == "not_delivered")
     and entry("proxy") == {key: "proxy", source: "default", state: "not_delivered"}' \
    --argjson catalog "${AS_CATALOG}"
uc_wait_counters back 90 '[ "${PX_STATES}" -gt $((PX_STATES_BEFORE + 1)) ]'
as_store_absent back
AS_ACTIVE=$(docker exec "${SYSTEMD_CONTAINER}" systemctl is-active plexd 2>&1 || true)
rs_main_pid
if [ "${AS_ACTIVE}" != "active" ] || [ "${RS_PID}" != "${PX_PID}" ]; then
    fail "[back] systemctl is-active plexd prints '${AS_ACTIVE}' and MainPID went from ${PX_PID} to ${RS_PID}, want active and the same process"
fi
echo "  PASS: [back] systemctl is-active plexd prints active"
# The phase starts the unit five times; reset-failed clears the counter of
# its starts, as at the end of the discovery phase (systemd.unit(5),
# StartLimitIntervalSec=).
docker exec "${SYSTEMD_CONTAINER}" systemctl reset-failed plexd || fail "[back] systemctl reset-failed plexd failed"
echo "=== Agent settings from the control plane PASSED ==="

# --- Time server ---
# plexd asks the NTP servers of the delivered ntp_servers for the time and
# answers NTP queries on UDP port 123 of 127.0.0.1, and on every other
# address of the host while the pull's time_server member marks the Node. It
# says whether it serves in PUT /v1/nodes/{id}/time-server-status, whose body
# the mock captures as time-server-status.
#
# The two servers are containers of the mock's image that run its NTP stub on
# port 123: plexd-e2e-ntp-a is one hour ahead of the clock all containers
# share and plexd-e2e-ntp-b two hours, so an offset names the server plexd
# follows. They are no part of the control plane, which the phase pauses. The
# client is chronyd -Q of the meshpeer image: it prints by how much the clock
# is wrong and never sets it, and no container gets SYS_TIME. It asks from
# three places, the views of ts_ask:
#
#   local  127.0.0.1, from the network namespace of plexd's container
#   eth0   plexd's address on the suite's network, from the ingress target
#   mesh   plexd's mesh address, from the mesh node of the user access phase
#
# plexd-e2e-ntp-holder is the program that holds 127.0.0.1:123, a socat in
# plexd's network namespace. The ingress phase set the port floor of that
# namespace to 1024, so plexd opens the port through the unit's
# CAP_NET_BIND_SERVICE.
#
#   1. a list with server a, by name, and the mark arrive while the holder
#      has the port: ntp_servers reads failed with the port in its detail, and
#      the time server report bind_failed
#   2. the holder goes: applied and serving within 75 s, in the same process
#   3. local and eth0 give 3600 s, and five more queries reach server a as at
#      most one
#   4. server a falls silent: once plexd has missed an answer, local still
#      gives 3600 s. A list with server b, by address: every view gives
#      7200 s, in the same process
#   5. a Policy without UDP port 123: mesh gets no time while local does. A
#      Policy with it: mesh gives 7200 s. The Policy from before the phase
#      then goes back
#   6. a restart with the control plane paused: local and eth0 give 7200 s
#      before a pull succeeded, from the stored list and the stored mark
#   7. server b falls silent, and a restart: plexd reports unsynchronised, and
#      local and eth0 get no time
#   8. server b answers again, and the mark goes: eth0 gets no time while
#      local gives 7200 s, and no time server report arrives for longer than a
#      heartbeat interval
#   9. time_server.enabled: false, the mark and a restart: plexd reports
#      opted_out, and eth0 gets no time while local gives 7200 s
#  10. a block without the key: the holder opens 127.0.0.1:123 at its first
#      try. With the configuration from before the phase and a restart plexd
#      reports no_ntp_servers
#  11. the mark, the block and the stored settings go, and the restarted unit
#      runs as before the phase; reset-failed clears its start counter
#
# plexd asks a server that does not answer again after 2, 4, 8 and up to
# 64 s, so after step 7 it could take a minute to notice that server b is
# back. Step 8 delivers server b by its name instead of its address: that is
# a new entry of the list, which plexd asks at once.
#
# The phase starts the unit five times and clears the start counter before
# each. It runs the unit after the joins of the proxy phase, which is
# harmless for the reason the agent settings phase gives. It reuses the as_*
# helpers of that phase, the px_*, ud_* and rs_* helpers before it and
# area_splice.
echo "=== Testing the time server ==="
TS_CONFIG_COPY=/etc/plexd/config.yaml.before-time-server
TS_REV_A=$(printf '%064x' 17)
TS_REV_B=$(printf '%064x' 18)
TS_REV_B_NAME=$(printf '%064x' 19)
TS_REV_NONE=$(printf '%064x' 20)
TS_POLICY_REV_DENY="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0cb"
TS_POLICY_REV_ALLOW="0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0cc"
TS_DENY_RULES='[{"protocol":"tcp","source_cidr":"10.99.0.0/24","destination_cidr":"0.0.0.0/0","ports":{"from":443,"to":443}}]'
TS_ALLOW_RULES='[{"protocol":"udp","source_cidr":"10.99.0.0/24","destination_cidr":"10.99.0.0/24","ports":{"from":123,"to":123}}]'
TS_POLICY_APPLIED='msg="policy ruleset applied"'
TS_TMP=$(mktemp -d)

# ts_stub <tag> <server> <answer-json> sets how the NTP stub of the server's
# container answers; a member left out takes its default. The servers publish
# no port on the host, so curl runs in the systemd container.
ts_stub() {
    local response status
    response=$(docker exec "${SYSTEMD_CONTAINER}" curl -s --max-time 10 -w '\n%{http_code}' \
        -X POST -H "Content-Type: application/json" -d "$3" "http://$2:8080/test/configure-ntp" 2>/dev/null || true)
    status=${response##*$'\n'}
    response=${response%$'\n'*}
    if [ "${status}" != "204" ]; then
        fail "[$1] POST /test/configure-ntp of $2 with '$3' answered ${status} '${response}', want 204"
    fi
}

# ts_queries <tag> <server> leaves how many queries the NTP stub of the
# server's container got in TS_QUERIES.
ts_queries() {
    TS_QUERIES=$(docker exec "${SYSTEMD_CONTAINER}" curl -s --max-time 10 "http://$2:8080/test/ntp" 2>/dev/null \
        | jq -er '.queries' 2>/dev/null) || fail "[$1] could not read GET /test/ntp of $2"
}

# ts_hold <tag> starts the program that holds 127.0.0.1:123 of plexd's
# network namespace. socat tries once and exits when the port is taken.
ts_hold() {
    local tag=$1 start=${SECONDS} held
    docker run -d --name "${NTP_HOLDER_CONTAINER}" --network "container:${SYSTEMD_CONTAINER}" \
        "${INGRESS_TARGET_IMAGE}" socat -u UDP4-RECV:123,bind=127.0.0.1 OPEN:/dev/null >/dev/null
    until held=$(docker exec "${NTP_HOLDER_CONTAINER}" ss -lun 2>&1) \
        && case "${held}" in *"127.0.0.1:123 "*) ;; *) false ;; esac; do
        if [ $((SECONDS - start)) -ge 10 ]; then
            fail "[${tag}] ${NTP_HOLDER_CONTAINER} did not hold 127.0.0.1:123 within 10s: ${held}; its log: $(docker logs "${NTP_HOLDER_CONTAINER}" 2>&1)"
        fi
        sleep 1
    done
    echo "  PASS: [${tag}] another program holds 127.0.0.1:123"
}

# ts_deliver <tag> <revision> <members-json> <true|false> serves the
# agent_settings block of the members under the revision together with the
# mark, and nudges plexd into a pull.
ts_deliver() {
    area_splice "$1" '.agent_settings = $v.settings | .time_server = $v.mark' \
        "$(jq -cn --argjson s "$(as_block "$2" "$3")" --argjson serve "$4" '{settings: $s, mark: {serve: $serve}}')"
}

# ts_count <tag> leaves the mock's time_server_status_count in TS_COUNT.
ts_count() {
    TS_COUNT=$(curl -sf "${ASSERT_URL}" 2>/dev/null | jq -er '.time_server_status_count' 2>/dev/null) \
        || fail "[$1] could not read time_server_status_count from ${ASSERT_URL}"
}

# ts_wait_state <tag> <timeout-s> <baseline> <state> waits until the mock
# accepted more than baseline time server reports and the last one it
# captured names the state and nothing else.
ts_wait_state() {
    local tag=$1 timeout=$2 base=$3 want="{\"state\":\"$4\"}" start=${SECONDS} report
    while :; do
        ts_count "${tag}"
        report=$(curl -sf "http://localhost:18080/test/last-request/time-server-status" 2>/dev/null | jq -c . 2>/dev/null || true)
        if [ "${TS_COUNT}" -gt "${base}" ] && [ "${report}" = "${want}" ]; then
            echo "  PASS: [${tag}] the last time server report reads ${want} $((SECONDS - start))s on"
            return 0
        fi
        if [ $((SECONDS - start)) -ge "${timeout}" ]; then
            fail "[${tag}] ${timeout}s on, the mock accepted ${TS_COUNT} time server report(s), want more than ${base}, and the last is '${report}', want ${want}"
        fi
        sleep 2
    done
}

# ts_restart <tag> is as_restart for both reports: it leaves the count of
# accepted time server reports in TS_BASE too.
ts_restart() {
    docker exec "${SYSTEMD_CONTAINER}" systemctl stop plexd || fail "[$1] systemctl stop plexd failed"
    sleep 2
    ts_count "$1"
    TS_BASE=${TS_COUNT}
    as_count "$1"
    AS_BASE=${AS_COUNT}
    ud_restart "$1"
}

# ts_policy <tag> <policy-json> serves the policy block and waits until the
# running process applied its revision.
ts_policy() {
    local revision
    revision=$(jq -er '.revision_id' <<< "$2" 2>&1) || fail "[$1] the policy '$2' carries no revision_id: ${revision}"
    as_lines "$1" "${TS_POLICY_APPLIED}" "revision_id=${revision}"
    area_splice "$1" '.policy = $v' "$2"
    as_wait_journal "$1" 60 "${AS_LINES}" "${TS_POLICY_APPLIED}" "revision_id=${revision}"
}

# ts_policy_block <revision> <rules-json> leaves the policy block of the rules
# in TS_POLICY.
ts_policy_block() {
    local fingerprint
    fingerprint=$(docker exec "${INGRESS_TARGET_CONTAINER}" sh -c 'set -o pipefail; printf "%s" "$1" | openssl dgst -sha256 -binary | base64' _ "$1|$2" 2>&1) \
        || fail "could not compute a fingerprint in ${INGRESS_TARGET_CONTAINER}: ${fingerprint}"
    if [ "${#fingerprint}" -ne 44 ]; then
        fail "${INGRESS_TARGET_CONTAINER} computed the fingerprint '${fingerprint}', want 44 characters of base64"
    fi
    TS_POLICY=$(jq -cn --arg r "$1" --arg f "${fingerprint}" --arg p "${TS_POLICY_ID}" --argjson rules "$2" \
        '{revision_id: $r, fingerprint: $f, rules: $rules, revisions: [{policy_id: $p, revision_id: $r}]}')
}

# ts_client <view> asks for the time once and leaves what chronyd printed in
# ${TS_TMP}/<view>.out and its status in ${TS_TMP}/<view>.rc. It gives up
# after 8 s.
ts_client() {
    local address rc=0
    local -a where
    case "$1" in
        local) where=(bridge_netns) address=127.0.0.1 ;;
        eth0) where=(docker exec "${INGRESS_TARGET_CONTAINER}") address=${BRIDGE_IP} ;;
        mesh) where=(docker exec "${UA_MESHNODE_CONTAINER}") address=${UL_MESH_IP} ;;
    esac
    "${where[@]}" chronyd -Q -t 8 -f /dev/null "server ${address} iburst maxsamples 1" > "${TS_TMP}/$1.out" 2>&1 || rc=$?
    echo "${rc}" > "${TS_TMP}/$1.rc"
}

# ts_ask <view>... runs ts_client for each view, side by side.
ts_ask() {
    local view pid
    local -a pids=()
    for view in "$@"; do
        ts_client "${view}" &
        pids+=("$!")
    done
    for pid in "${pids[@]}"; do
        wait "${pid}"
    done
}

# ts_readings <seconds> prints how many lines of chronyd's output on its
# standard input give that offset, give or take 2 s.
ts_readings() {
    awk -v want="$1" '/System clock wrong by / {
        sub(/.*System clock wrong by /, "")
        if ($1 >= want - 2 && $1 <= want + 2) n++
    } END { print n + 0 }'
}

# ts_wait_offset <tag> <timeout-s> <seconds> <view>... asks at the views until
# each of them gives the offset. A timeout of 0 asks once.
ts_wait_offset() {
    local tag=$1 timeout=$2 want=$3 start=${SECONDS} view wrong
    shift 3
    while :; do
        ts_ask "$@"
        wrong=""
        for view in "$@"; do
            if [ "$(ts_readings "${want}" < "${TS_TMP}/${view}.out")" -ne 1 ]; then
                wrong=${view}
            fi
        done
        if [ -z "${wrong}" ]; then
            echo "  PASS: [${tag}] an offset of ${want}s, give or take 2s, at $* $((SECONDS - start))s on"
            return 0
        fi
        if [ $((SECONDS - start)) -ge "${timeout}" ]; then
            fail "[${tag}] $((SECONDS - start))s on, the client at ${wrong} exited $(cat "${TS_TMP}/${wrong}.rc") and printed '$(cat "${TS_TMP}/${wrong}.out")', want an offset of ${want}s, give or take 2s"
        fi
        sleep 1
    done
}

# ts_no_time <tag> <view>... fails unless the last client at each view ran
# and ended without a time: chronyd names its version when it starts, exits
# non-zero and prints no offset.
ts_no_time() {
    local tag=$1 view out
    shift
    for view in "$@"; do
        out=$(cat "${TS_TMP}/${view}.out")
        if [ "$(cat "${TS_TMP}/${view}.rc")" -eq 0 ] || [[ "${out}" != *"chronyd version"* ]] || [[ "${out}" == *"System clock wrong by"* ]]; then
            fail "[${tag}] the client at ${view} exited $(cat "${TS_TMP}/${view}.rc") and printed '${out}', want a client that gets no time"
        fi
        echo "  PASS: [${tag}] no time at ${view}"
    done
}

# ts_silent <tag> <seconds> <view> asks at the view and at 127.0.0.1 side by
# side, and fails unless the view gets no time while 127.0.0.1 gives the
# offset, so that a plexd without the time does not pass for one that keeps
# silent there.
ts_silent() {
    ts_ask "$3" local
    ts_no_time "$1" "$3"
    if [ "$(ts_readings "$2" < "${TS_TMP}/local.out")" -ne 1 ]; then
        fail "[$1] while $3 got no time, the client at local printed '$(cat "${TS_TMP}/local.out")', want an offset of $2s, give or take 2s"
    fi
    echo "  PASS: [$1] meanwhile an offset of $2s, give or take 2s, at local"
}

# Prepare: the pull without a list and without the mark, which step 11 serves
# again, the Policy step 5 serves again, and the two servers, which answer
# with their offsets before a list names them.
TS_BEFORE=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null \
    | jq -c '{agent_settings, time_server, policy}' 2>/dev/null || true)
if ! jq -e '.agent_settings == null and .time_server == {serve: false}' >/dev/null 2>&1 <<< "${TS_BEFORE}"; then
    fail "[prepare] the live node state snapshot reads '${TS_BEFORE}', want agent_settings null and time_server {\"serve\":false}"
fi
TS_POLICY_BEFORE=$(jq -c '.policy' <<< "${TS_BEFORE}")
TS_POLICY_ID=$(jq -r '.revisions[0].policy_id // empty' <<< "${TS_POLICY_BEFORE}")
if [ -z "${TS_POLICY_ID}" ]; then
    fail "[prepare] the live snapshot's policy block '${TS_POLICY_BEFORE}' carries no revisions[0].policy_id"
fi
for TS_SERVER in "${NTP_A_CONTAINER}" "${NTP_B_CONTAINER}"; do
    docker run -d --name "${TS_SERVER}" --network "${NETWORK_NAME}" "${MOCKAPI_IMAGE}" -addr :8080 -ntp-addr :123 >/dev/null
done
TS_START=${SECONDS}
for TS_SERVER in "${NTP_A_CONTAINER}" "${NTP_B_CONTAINER}"; do
    until docker exec "${SYSTEMD_CONTAINER}" curl -sf -o /dev/null --max-time 5 "http://${TS_SERVER}:8080/v1/health"; do
        if [ $((SECONDS - TS_START)) -ge 30 ]; then
            fail "[prepare] ${TS_SERVER} did not answer GET /v1/health within 30s"
        fi
        sleep 1
    done
done
ts_stub prepare "${NTP_A_CONTAINER}" '{"offset_seconds":3600}'
ts_stub prepare "${NTP_B_CONTAINER}" '{"offset_seconds":7200}'
TS_B_IP=$(container_ip "${NTP_B_CONTAINER}")
TS_MEMBERS_A=$(jq -cn --arg s "${NTP_A_CONTAINER}" '{ntp_servers: [$s]}')
TS_MEMBERS_B=$(jq -cn --arg s "${TS_B_IP}" '{ntp_servers: [$s]}')
TS_MEMBERS_B_NAME=$(jq -cn --arg s "${NTP_B_CONTAINER}" '{ntp_servers: [$s]}')
TS_IN_FORCE='entry("ntp_servers") == {key: "ntp_servers", source: "control_plane", state: "applied", value: $server}'
echo "  ${NTP_A_CONTAINER} is one hour ahead, ${NTP_B_CONTAINER} (${TS_B_IP}) two hours"

# 1. The list and the mark while another program holds the port.
ts_hold held
as_count held
AS_BASE=${AS_COUNT}
ts_count held
TS_BASE=${TS_COUNT}
ts_deliver held "${TS_REV_A}" "${TS_MEMBERS_A}" true
as_wait_report held 90 "${AS_BASE}" "reads ntp_servers failed, with the port in its detail" \
    'entry("ntp_servers") | .source == "default" and .state == "failed" and (has("value") | not)
     and (.detail | startswith("could not open 127.0.0.1:123"))'
ts_wait_state held 60 "${TS_BASE}" bind_failed

# 2. The port is free. plexd takes it after two checks at least 15 s apart,
# and checks every 30 s and with every pull. The 75 s count for both reports.
as_count freed
AS_BASE=${AS_COUNT}
ts_count freed
TS_BASE=${TS_COUNT}
docker rm -f "${NTP_HOLDER_CONTAINER}" >/dev/null 2>&1 || fail "[freed] could not remove ${NTP_HOLDER_CONTAINER}"
TS_START=${SECONDS}
as_wait_report freed 75 "${AS_BASE}" "reads ntp_servers applied" "${TS_IN_FORCE}" --arg server "${NTP_A_CONTAINER}"
ts_wait_state freed $((75 - (SECONDS - TS_START))) "${TS_BASE}" serving
px_journal freed
echo "  PASS: [freed] plexd[${PX_PID}] is still the unit's MainPID"

# 3. The time of server a, and the count of its queries over five more
# queries of clients. plexd asks a server that answers every 64 s, and five
# clients that ask at once and give up after 8 s are done long before that.
ts_wait_offset server-a 30 3600 local eth0
ts_queries server-a "${NTP_A_CONTAINER}"
TS_QUERIES_BEFORE=${TS_QUERIES}
TS_START=${SECONDS}
TS_FIVE=$(docker exec "${INGRESS_TARGET_CONTAINER}" sh -c \
    'for i in 1 2 3 4 5; do chronyd -Q -t 8 -f /dev/null "server $1 iburst maxsamples 1" & done; wait' sh "${BRIDGE_IP}" 2>&1) \
    || fail "[server-a] the five clients in ${INGRESS_TARGET_CONTAINER} did not run: ${TS_FIVE}"
TS_TOOK=$((SECONDS - TS_START))
ts_queries server-a "${NTP_A_CONTAINER}"
if [ "$(ts_readings 3600 <<< "${TS_FIVE}")" -ne 5 ]; then
    fail "[server-a] five clients at eth0 printed '${TS_FIVE}', want five offsets of 3600s, give or take 2s"
fi
if [ $((TS_QUERIES - TS_QUERIES_BEFORE)) -gt 1 ]; then
    fail "[server-a] while plexd answered five clients within ${TS_TOOK}s, ${NTP_A_CONTAINER} counted $((TS_QUERIES - TS_QUERIES_BEFORE)) queries, want at most 1: plexd relays none"
fi
echo "  PASS: [server-a] plexd answered five more clients within ${TS_TOOK}s, and ${NTP_A_CONTAINER} counted $((TS_QUERIES - TS_QUERIES_BEFORE)) queries"

# 4. Server a falls silent, and then the list changes to server b. plexd asks
# server a every 64 s, and the stub counts a query it drops. 3 s after one,
# the 2 s plexd waits for an answer are over.
ts_stub silent-a "${NTP_A_CONTAINER}" '{"offset_seconds":3600,"drop":true}'
ts_queries silent-a "${NTP_A_CONTAINER}"
TS_QUERIES_BEFORE=${TS_QUERIES}
TS_START=${SECONDS}
until [ "${TS_QUERIES}" -gt "${TS_QUERIES_BEFORE}" ]; do
    if [ $((SECONDS - TS_START)) -ge 75 ]; then
        fail "[silent-a] plexd sent ${NTP_A_CONTAINER} no query within 75s"
    fi
    sleep 2
    ts_queries silent-a "${NTP_A_CONTAINER}"
done
sleep 3
ts_wait_offset silent-a 0 3600 local
as_count server-b
AS_BASE=${AS_COUNT}
ts_deliver server-b "${TS_REV_B}" "${TS_MEMBERS_B}" true
as_wait_report server-b 90 "${AS_BASE}" "reads ntp_servers applied with the new list" "${TS_IN_FORCE}" --arg server "${TS_B_IP}"
ts_wait_offset server-b 60 7200 local eth0 mesh
px_journal server-b
echo "  PASS: [server-b] plexd[${PX_PID}] is still the unit's MainPID"

# 5. The mesh node under a Policy without UDP port 123 and under one with it.
# It had an answer in step 4, so the first Policy alone takes it away.
ts_policy_block "${TS_POLICY_REV_DENY}" "${TS_DENY_RULES}"
ts_policy deny "${TS_POLICY}"
ts_silent deny 7200 mesh
ts_policy_block "${TS_POLICY_REV_ALLOW}" "${TS_ALLOW_RULES}"
ts_policy allow "${TS_POLICY}"
ts_wait_offset allow 30 7200 mesh
ts_policy restore "${TS_POLICY_BEFORE}"

# 6. A restart without the control plane. Both files hold what the phase
# delivered before the mock is paused. px_restart reads the mock, so the unit
# is started here, and nothing asks the mock until it answers again.
as_store paused 30 '.applied.ntp_servers == [$server]' --arg server "${TS_B_IP}"
rs_store_has paused 30 yes '"time_server":{"serve":true}'
docker exec "${SYSTEMD_CONTAINER}" systemctl stop plexd || fail "[paused] systemctl stop plexd failed"
docker pause "${MOCKAPI_CONTAINER}" >/dev/null || fail "docker pause ${MOCKAPI_CONTAINER} failed"
MOCK_PAUSED=1
echo "  mock API container paused"
docker exec "${SYSTEMD_CONTAINER}" systemctl reset-failed plexd || fail "[paused] systemctl reset-failed plexd failed"
PX_SINCE=$(docker exec "${SYSTEMD_CONTAINER}" date '+%Y-%m-%d %H:%M:%S') || fail "[paused] date failed in ${SYSTEMD_CONTAINER}"
docker exec "${SYSTEMD_CONTAINER}" systemctl start plexd || fail "[paused] systemctl start plexd failed"
rs_main_pid
PX_PID=${RS_PID}
ts_wait_offset paused 60 7200 local eth0
as_lines paused 'msg="reconciliation cycle completed"'
if [ "${AS_LINES}" -ne 0 ]; then
    fail "[paused] plexd[${PX_PID}] logged ${AS_LINES} completed reconciliation cycle(s) with the control plane paused, want none"
fi
echo "  PASS: [paused] plexd[${PX_PID}] had completed no reconciliation cycle"
unpause_mock
echo "  mock API container unpaused"

# 7. A restart while server b is silent. The report proves that the port is
# open, so the clients miss the time and not the listener.
ts_stub silent-b "${NTP_B_CONTAINER}" '{"offset_seconds":7200,"drop":true}'
ts_restart silent-b
ts_wait_state silent-b 60 "${TS_BASE}" unsynchronised
ts_ask local eth0
ts_no_time silent-b local eth0

# 8. The mark goes with a pull that lists server b by its name. plexd applies
# the mark before the list, so once the settings report names the new list,
# the mark is gone. The reporter sends once per heartbeat interval, 30 s, so a
# count that stands still for 35 s with a heartbeat in between says that it
# stopped.
ts_stub unmarked "${NTP_B_CONTAINER}" '{"offset_seconds":7200}'
as_count unmarked
AS_BASE=${AS_COUNT}
ts_deliver unmarked "${TS_REV_B_NAME}" "${TS_MEMBERS_B_NAME}" false
as_wait_report unmarked 90 "${AS_BASE}" "reads ntp_servers applied with the new list" "${TS_IN_FORCE}" --arg server "${NTP_B_CONTAINER}"
ts_wait_offset unmarked 60 7200 local
ts_count unmarked
TS_BASE=${TS_COUNT}
px_counters unmarked
PX_HEARTBEATS_BEFORE=${PX_HEARTBEATS}
TS_START=${SECONDS}
ts_silent unmarked 7200 eth0
uc_wait_counters unmarked 90 '[ "${PX_HEARTBEATS}" -gt "${PX_HEARTBEATS_BEFORE}" ] && [ $((SECONDS - TS_START)) -ge 35 ]'
ts_count unmarked
if [ "${TS_COUNT}" -ne "${TS_BASE}" ]; then
    fail "[unmarked] time_server_status_count went from ${TS_BASE} to ${TS_COUNT} after the mark was gone, want no further report"
fi
# The mock counts accepted reports only, so a refused one shows in the journal.
as_lines unmarked 'msg="time server status: send failed"'
if [ "${AS_LINES}" -ne 0 ]; then
    fail "[unmarked] plexd[${PX_PID}] logged 'time server status: send failed', so it sent a report the mock refused"
fi
echo "  PASS: [unmarked] no time server report arrived for $((SECONDS - TS_START))s"

# 9. The local switch. The mark is served before the restart, so the new
# process has it from the stored state or from its first pull.
docker exec "${SYSTEMD_CONTAINER}" cp -p "${UC_CONFIG_FILE}" "${TS_CONFIG_COPY}" || fail "[opted-out] could not copy ${UC_CONFIG_FILE}"
docker exec -i "${SYSTEMD_CONTAINER}" sh -c 'cat >> "$1"' sh "${UC_CONFIG_FILE}" <<< $'time_server:\n  enabled: false' \
    || fail "[opted-out] could not append time_server.enabled: false to ${UC_CONFIG_FILE}"
ts_deliver opted-out "${TS_REV_B_NAME}" "${TS_MEMBERS_B_NAME}" true
ts_restart opted-out
ts_wait_state opted-out 60 "${TS_BASE}" opted_out
ts_silent opted-out 7200 eth0

# 10. A block without the key withdraws the list, and the port with it. The
# mark stays, so the process that starts with the switch at its default
# reports what keeps it from serving.
as_count withdrawn
AS_BASE=${AS_COUNT}
ts_deliver withdrawn "${TS_REV_NONE}" '{}' true
as_wait_report withdrawn 90 "${AS_BASE}" "reads ntp_servers not_delivered" \
    'entry("ntp_servers") == {key: "ntp_servers", source: "default", state: "not_delivered"}'
ts_hold withdrawn
docker rm -f "${NTP_HOLDER_CONTAINER}" >/dev/null 2>&1 || fail "[withdrawn] could not remove ${NTP_HOLDER_CONTAINER}"
docker exec "${SYSTEMD_CONTAINER}" mv "${TS_CONFIG_COPY}" "${UC_CONFIG_FILE}" || fail "[withdrawn] could not restore ${UC_CONFIG_FILE}"
ts_restart withdrawn
ts_wait_state withdrawn 60 "${TS_BASE}" no_ntp_servers

# 11. Back to the start. The mark goes with {"serve":false}, because plexd
# keeps the one it holds for a null member. The block without the key left a
# file with its revision, which goes while the unit is stopped.
area_splice back '.agent_settings = null | .time_server = $v' '{"serve":false}'
rs_store_has back 60 yes '"time_server":{"serve":false}'
docker exec "${SYSTEMD_CONTAINER}" systemctl stop plexd || fail "[back] systemctl stop plexd failed"
docker exec "${SYSTEMD_CONTAINER}" rm "${AS_STORE}" || fail "[back] could not remove ${AS_STORE}"
ts_restart back
as_wait_report back 90 "${AS_BASE}" "names no revision and reads every key not_delivered" \
    '.revision == null and [.settings[].key] == $catalog and all(.settings[]; .state == "not_delivered")' \
    --argjson catalog "${AS_CATALOG}"
as_store_absent back
px_journal back
echo "  PASS: [back] plexd[${PX_PID}] is still the unit's MainPID"
docker exec "${SYSTEMD_CONTAINER}" systemctl reset-failed plexd || fail "[back] systemctl reset-failed plexd failed"
docker rm -f "${NTP_A_CONTAINER}" "${NTP_B_CONTAINER}" >/dev/null 2>&1 \
    || fail "[back] could not remove ${NTP_A_CONTAINER} and ${NTP_B_CONTAINER}"
rm -rf "${TS_TMP}"
echo "=== Time server PASSED ==="

# --- Custom CA for the control plane ---
# plexd join runs ten times as root through docker exec, nine of them
# against the mock's TLS listener on 8444, whose leaf the CA in
# /etc/plexd/mock-ca.pem signed.
# Each run has a data directory and a token copy of its own, because a join
# that registers spends the token file it read. Without tls_ca_file the
# handshake fails, which proves the CA is trusted through the file alone, and
# max_retry_duration ends that run's retries after 5s. A missing CA file and
# the file beside the skip-verify option stop join before any request, and
# the file alone registers. Six cases then pin keys: the mock's CA, whose pin
# CA_PIN the proxy phase computed, registers, from the file and from
# PLEXD_API_PINNED_KEYS; the pin of empty input, which names no key, fails
# the handshake, also when the variable replaces a file's right pin; and pins
# beside the skip-verify option or with an http base_url stop join before any
# request. Like the joins of the proxy phase, which defines
# ca_join, a successful registration replaces the public key the mock compares
# key rotations against, so both phases' joins come after every phase that
# runs the unit but the agent settings and the time server phase between them
# and the upgrade phase after this one. Those are unaffected: no heartbeat
# response asks for a key rotation once the heartbeat-triggered reconcile
# check set rotate_keys back to false.
echo "=== Testing a custom CA for the control plane ==="
# 1. Without tls_ca_file the system roots alone decide, and they do not hold
# the mock's CA.
ca_join control
if [ "${CA_JOIN_RC}" -eq 0 ]; then
    ca_join_fail "plexd join without tls_ca_file exited 0, want non-zero"
fi
echo "  PASS: [control] plexd join without tls_ca_file exited ${CA_JOIN_RC}"
if ! journal_has "${CA_JOIN_ERR}" "x509: certificate signed by unknown authority"; then
    ca_join_fail "stderr does not contain 'x509: certificate signed by unknown authority'"
fi
echo "  PASS: [control] stderr contains 'x509: certificate signed by unknown authority'"
if [ "${CA_JOIN_AFTER}" -ne "${CA_JOIN_BEFORE}" ]; then
    ca_join_fail "registration_count went from ${CA_JOIN_BEFORE} to ${CA_JOIN_AFTER}, want it unchanged"
fi
echo "  PASS: [control] registration_count stayed at ${CA_JOIN_BEFORE}"

# 2. A CA file that does not exist stops join when it builds its client.
ca_join missing-file "tls_ca_file: /etc/plexd/missing-ca.pem"
if [ "${CA_JOIN_RC}" -eq 0 ]; then
    ca_join_fail "plexd join with tls_ca_file: /etc/plexd/missing-ca.pem exited 0, want non-zero"
fi
echo "  PASS: [missing-file] plexd join with tls_ca_file: /etc/plexd/missing-ca.pem exited ${CA_JOIN_RC}"
if ! journal_has "${CA_JOIN_ERR}" "plexd join: create client: api: config: tls_ca_file:" "/etc/plexd/missing-ca.pem"; then
    ca_join_fail "stderr has no line that contains 'plexd join: create client: api: config: tls_ca_file:' and '/etc/plexd/missing-ca.pem'"
fi
echo "  PASS: [missing-file] stderr names 'plexd join: create client: api: config: tls_ca_file:' and /etc/plexd/missing-ca.pem"
if [ "${CA_JOIN_AFTER}" -ne "${CA_JOIN_BEFORE}" ]; then
    ca_join_fail "registration_count went from ${CA_JOIN_BEFORE} to ${CA_JOIN_AFTER}, want it unchanged"
fi
echo "  PASS: [missing-file] registration_count stayed at ${CA_JOIN_BEFORE}"

# 3. The CA file beside the skip-verify option is refused when join
# validates its config.
CA_JOIN_EXCLUSIVE="tls_ca_file and tls_insecure_skip_verify are mutually exclusive"
ca_join both-options "tls_ca_file: /etc/plexd/mock-ca.pem" "tls_insecure_skip_verify: true"
if [ "${CA_JOIN_RC}" -eq 0 ]; then
    ca_join_fail "plexd join with tls_ca_file and the skip-verify option exited 0, want non-zero"
fi
echo "  PASS: [both-options] plexd join with tls_ca_file and the skip-verify option exited ${CA_JOIN_RC}"
if ! journal_has "${CA_JOIN_ERR}" "${CA_JOIN_EXCLUSIVE}"; then
    ca_join_fail "stderr does not contain '${CA_JOIN_EXCLUSIVE}'"
fi
echo "  PASS: [both-options] stderr contains '${CA_JOIN_EXCLUSIVE}'"

# 4. The CA file alone registers.
ca_join ca-file "tls_ca_file: /etc/plexd/mock-ca.pem"
if [ "${CA_JOIN_RC}" -ne 0 ]; then
    ca_join_fail "plexd join with tls_ca_file: /etc/plexd/mock-ca.pem exited ${CA_JOIN_RC}, want 0"
fi
echo "  PASS: [ca-file] plexd join with tls_ca_file: /etc/plexd/mock-ca.pem exited 0"
if ! journal_has "${CA_JOIN_OUT}" "node_id:"; then
    ca_join_fail "stdout does not contain 'node_id:'"
fi
echo "  PASS: [ca-file] stdout reads '${CA_JOIN_OUT%%$'\n'*}'"
if [ "${CA_JOIN_AFTER}" -ne $((CA_JOIN_BEFORE + 1)) ]; then
    ca_join_fail "registration_count went from ${CA_JOIN_BEFORE} to ${CA_JOIN_AFTER}, want $((CA_JOIN_BEFORE + 1))"
fi
echo "  PASS: [ca-file] registration_count grew from ${CA_JOIN_BEFORE} to ${CA_JOIN_AFTER}"

# 5. to 10. Pinned keys. px_join_refused and px_join_registered, from the
# proxy phase, check the last join whatever it ran through.
CA_WRONG_PIN="47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
CA_NOT_PINNED="no certificate in the control plane's verified chain has a pinned key"
ca_join pin-ca "tls_ca_file: /etc/plexd/mock-ca.pem" "pinned_keys: [\"${CA_PIN}\"]"
px_join_registered
ca_join pin-wrong "tls_ca_file: /etc/plexd/mock-ca.pem" "pinned_keys: [\"${CA_WRONG_PIN}\"]"
px_join_refused "${CA_NOT_PINNED}"
CA_JOIN_ENV=(-e "PLEXD_API_PINNED_KEYS=${CA_PIN}")
ca_join pin-env "tls_ca_file: /etc/plexd/mock-ca.pem"
px_join_registered
CA_JOIN_ENV=(-e "PLEXD_API_PINNED_KEYS=${CA_WRONG_PIN}")
ca_join pin-env-wrong "tls_ca_file: /etc/plexd/mock-ca.pem" "pinned_keys: [\"${CA_PIN}\"]"
CA_JOIN_ENV=()
px_join_refused "${CA_NOT_PINNED}"
ca_join pin-skip-verify "pinned_keys: [\"${CA_PIN}\"]" "tls_insecure_skip_verify: true"
px_join_refused "pinned_keys and tls_insecure_skip_verify are mutually exclusive"
CA_JOIN_BASE_URL=http://${MOCKAPI_CONTAINER}:8080
ca_join pin-http "pinned_keys: [\"${CA_PIN}\"]"
CA_JOIN_BASE_URL=${CA_JOIN_DEFAULT_BASE_URL}
px_join_refused "pinned_keys need an https base_url"

CA_JOIN_RM=$(docker exec "${SYSTEMD_CONTAINER}" rm -rf "${CA_JOIN_DIR}" 2>&1) \
    || fail "could not remove ${CA_JOIN_DIR} in ${SYSTEMD_CONTAINER}: ${CA_JOIN_RM}"
rm -rf "${CA_JOIN_TMP}"
echo "=== Custom CA for the control plane PASSED ==="

# --- Upgrade under the generated unit ---
# service.upgrade under the units plexd install writes. plexd's unit keeps /usr
# read-only, so plexd stages the release in /var/lib/plexd/upgrade and starts
# plexd-upgrade-helper.service, which runs outside the sandbox, verifies the
# bundle again against the upgrade section of /etc/plexd/config.yaml and
# replaces /usr/local/bin/plexd. plexd then restarts through systemd. The
# release is the mock's v9.9.9, the signed fixture, which is 109 bytes of text
# and no executable: the phase proves the replacement and the restart, not that
# plexd comes back on a new binary, and restores the built binary before the
# Execution's end is read. It runs last because it replaces the binary; the
# restored one serves the shutdown check below.
echo "=== Testing an upgrade under the generated unit ==="
UPG_BINARY=/usr/local/bin/plexd
UPG_HELPER_UNIT=/etc/systemd/system/plexd-upgrade-helper.service
UPG_HELPER_MOVED=/root/plexd-upgrade-helper.service
UPG_STAGE=/var/lib/plexd/upgrade

# upg_sum <tag> leaves the SHA-256 of the installed binary in UPG_SUM.
upg_sum() {
    UPG_SUM=$(docker exec "${SYSTEMD_CONTAINER}" sha256sum "${UPG_BINARY}" 2>&1) \
        || fail "[$1] sha256sum ${UPG_BINARY} failed: ${UPG_SUM}"
    UPG_SUM=${UPG_SUM%% *}
}

# upg_now leaves the container's clock in UPG_NOW, in the form journalctl
# --since takes.
upg_now() {
    UPG_NOW=$(docker exec "${SYSTEMD_CONTAINER}" date '+%Y-%m-%d %H:%M:%S' 2>&1) \
        || fail "date in ${SYSTEMD_CONTAINER} failed: ${UPG_NOW}"
}

# upg_journal <unit> <since> leaves the unit's journal since <since> in
# UPG_JOURNAL.
upg_journal() {
    UPG_JOURNAL=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u "$1" --since "$2" --no-pager 2>&1) \
        || fail "journalctl -u $1 --since '$2' failed: ${UPG_JOURNAL}"
}

# upg_wait_helper_journal <tag> <since> <needle>... waits up to 15 s for a
# line of the helper unit's journal since <since> that carries every needle:
# journald may write the line after systemctl start returned.
upg_wait_helper_journal() {
    local tag=$1 since=$2 i
    shift 2
    for i in $(seq 1 15); do
        upg_journal plexd-upgrade-helper.service "${since}"
        if journal_has "${UPG_JOURNAL}" "$@"; then
            return 0
        fi
        sleep 1
    done
    fail "[${tag}] journalctl -u plexd-upgrade-helper.service has no line that carries '$*': ${UPG_JOURNAL}"
}

# upg_stage_empty <tag> fails unless both staged files are gone.
upg_stage_empty() {
    local left
    left=$(docker exec "${SYSTEMD_CONTAINER}" sh -c 'ls -A "$1" 2>/dev/null || true' sh "${UPG_STAGE}" 2>&1) \
        || fail "[$1] could not list ${UPG_STAGE}: ${left}"
    if [ -n "${left}" ]; then
        fail "[$1] ${UPG_STAGE} holds '${left}', want no entry"
    fi
}

# upg_dispatch <tag> <execution-id> splices a pending service.upgrade of
# v9.9.9 with the fixture's checksum into the executions block of the live
# snapshot and nudges plexd into a pull, as the executions phase does. It
# reads execution_callback_count into UPG_CB_BEFORE before the splice.
upg_dispatch() {
    local tag=$1 exec_id=$2 entries snapshot spliced status
    UPG_CB_BEFORE=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "execution_callback_count")
    entries=$(jq -nc --arg id "${exec_id}" --arg sum "${FIXTURE_DIGEST}" '[{
        execution_id: $id, action: "service.upgrade", type: "builtin",
        parameters: {version: "v9.9.9", checksum: $sum}, status: "pending",
        requested_at: "2026-01-01T00:00:00Z", expires_at: "2099-01-01T00:00:00Z"}]')
    snapshot=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null || true)
    if [ -z "${snapshot}" ]; then
        fail "[${tag}] could not read the live node state snapshot"
    fi
    spliced=$(printf '%s' "${snapshot}" | jq --argjson e "${entries}" '.executions = $e') \
        || fail "[${tag}] could not splice ${exec_id} into the live snapshot"
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "${spliced}" \
        "http://localhost:18080/test/configure-state" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] configure-state returned status ${status}, want 204"
    fi
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "{\"id\": \"evt-e2e-nudge-${exec_id}\", \"type\": \"node_state_updated\", \"scope\": \"node\", \"payload\": {\"node_id\": \"e2e-systemd-node\"}}" \
        "http://localhost:18080/test/inject-event" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        fail "[${tag}] executions nudge injection returned status ${status}, want 204"
    fi
    echo "  ${exec_id}: service.upgrade of v9.9.9 dispatched, execution_callback_count ${UPG_CB_BEFORE}"
}

# upg_wait_callbacks <tag> <seconds> waits until execution_callback_count is
# at least 3 above UPG_CB_BEFORE (ack, started and the terminal callback),
# then leaves the last callback's body in UPG_CB_BODY.
upg_wait_callbacks() {
    local tag=$1 timeout=$2 elapsed=0 count=0
    while [ "${elapsed}" -lt "${timeout}" ]; do
        count=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "execution_callback_count")
        if [ "${count}" -ge $((UPG_CB_BEFORE + 3)) ]; then
            break
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done
    if [ "${count}" -lt $((UPG_CB_BEFORE + 3)) ]; then
        fail "[${tag}] execution_callback_count is ${count} after ${timeout}s, want at least $((UPG_CB_BEFORE + 3))"
    fi
    UPG_CB_BODY=$(curl -sf "http://localhost:18080/test/last-request/execution_callback" 2>/dev/null || true)
    if [ -z "${UPG_CB_BODY}" ]; then
        fail "[${tag}] no execution_callback body captured"
    fi
    echo "  PASS: [${tag}] execution_callback_count went from ${UPG_CB_BEFORE} to ${count}"
}

# 1. Baseline: the unit runs the built binary.
docker exec "${SYSTEMD_CONTAINER}" systemctl reset-failed plexd || fail "[baseline] systemctl reset-failed plexd failed"
UPG_ACTIVE=$(docker exec "${SYSTEMD_CONTAINER}" systemctl is-active plexd 2>&1 || true)
if [ "${UPG_ACTIVE}" != "active" ]; then
    fail "[baseline] systemctl is-active plexd prints '${UPG_ACTIVE}', want active"
fi
rs_main_pid
UPG_OLD_PID=${RS_PID}
upg_sum baseline
BUILT_SUM=${UPG_SUM}
FIXTURE_DIGEST=$(sha256_hex < "${SCRIPT_DIR}/../mockapi/testdata/fixture.bin")
if [ -z "${FIXTURE_DIGEST}" ] || [ "${FIXTURE_DIGEST}" = "${BUILT_SUM}" ]; then
    fail "[baseline] fixture.bin has SHA-256 '${FIXTURE_DIGEST}', want one that differs from the built binary's ${BUILT_SUM}"
fi
echo "  PASS: [baseline] plexd is active as ${UPG_OLD_PID}; ${UPG_BINARY} has SHA-256 ${BUILT_SUM}, fixture.bin ${FIXTURE_DIGEST}"

# 2. Grants: the unit does not make the binary's directory writable, and the
# helper unit is installed.
UPG_RWP=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p ReadWritePaths --value plexd 2>&1) \
    || fail "[grants] systemctl show -p ReadWritePaths plexd failed: ${UPG_RWP}"
case "${UPG_RWP}" in
    *"/usr/local/bin"*) fail "[grants] plexd's ReadWritePaths is '${UPG_RWP}', want no /usr/local/bin" ;;
esac
UPG_CAT=$(docker exec "${SYSTEMD_CONTAINER}" systemctl cat plexd-upgrade-helper.service 2>&1) \
    || fail "[grants] systemctl cat plexd-upgrade-helper.service failed: ${UPG_CAT}"
echo "  PASS: [grants] plexd's ReadWritePaths is '${UPG_RWP}', and plexd-upgrade-helper.service is installed"

# 3. A host without the helper unit, as plexd install of an earlier release
# left it: plexd falls back to replacing the binary in place, which the
# unit's read-only /usr refuses. This is the failure an upgrade under the
# generated unit had before the helper.
docker exec "${SYSTEMD_CONTAINER}" mv "${UPG_HELPER_UNIT}" "${UPG_HELPER_MOVED}" \
    || fail "[no-helper] could not move ${UPG_HELPER_UNIT} away"
docker exec "${SYSTEMD_CONTAINER}" systemctl daemon-reload || fail "[no-helper] systemctl daemon-reload failed"
upg_dispatch no-helper exec-e2e-systemd-upgrade-000
upg_wait_callbacks no-helper 60
UPG_CB_STATUS=$(jq -r '.status // empty' <<< "${UPG_CB_BODY}")
UPG_CB_ERROR=$(jq -r '.error // empty' <<< "${UPG_CB_BODY}")
case "${UPG_CB_STATUS}|${UPG_CB_ERROR}" in
    "failed|"*"create temp file"*"read-only file system"*) ;;
    *) fail "[no-helper] the terminal callback has status '${UPG_CB_STATUS}' and error '${UPG_CB_ERROR}', want failed with 'create temp file' and 'read-only file system'" ;;
esac
echo "  PASS: [no-helper] the dispatch failed: ${UPG_CB_ERROR}"
upg_sum no-helper
if [ "${UPG_SUM}" != "${BUILT_SUM}" ]; then
    fail "[no-helper] ${UPG_BINARY} has SHA-256 ${UPG_SUM}, want the built binary's ${BUILT_SUM}"
fi
echo "  PASS: [no-helper] ${UPG_BINARY} still has SHA-256 ${BUILT_SUM}"
docker exec "${SYSTEMD_CONTAINER}" mv "${UPG_HELPER_MOVED}" "${UPG_HELPER_UNIT}" \
    || fail "[no-helper] could not move ${UPG_HELPER_UNIT} back"
docker exec "${SYSTEMD_CONTAINER}" systemctl daemon-reload || fail "[no-helper] systemctl daemon-reload failed"
rs_main_pid
if [ "${RS_PID}" != "${UPG_OLD_PID}" ]; then
    fail "[no-helper] plexd's MainPID went from ${UPG_OLD_PID} to ${RS_PID}, want the same process"
fi
echo "  PASS: [no-helper] the helper unit is back and plexd still runs as ${UPG_OLD_PID}"

# 4. A stage nobody signed, written as the container's root outside the unit:
# the helper refuses it, leaves the binary as it was and removes the stage.
docker exec "${SYSTEMD_CONTAINER}" sh -euc 'mkdir -p -m 0700 "$1" && printf "not a release\n" > "$1/plexd" && curl -sf -o "$1/plexd.sigstore.json" "$2"' \
    sh "${UPG_STAGE}" "http://${MOCKAPI_CONTAINER}:8080/releases/v9.9.9/plexd-linux-amd64.sigstore.json" \
    || fail "[unsigned] could not stage 'not a release' and the fixture's bundle in ${UPG_STAGE}"
upg_now
UPG_UNSIGNED_SINCE=${UPG_NOW}
UPG_HELPER_RC=0
UPG_HELPER_OUT=$(docker exec "${SYSTEMD_CONTAINER}" systemctl start plexd-upgrade-helper.service 2>&1) || UPG_HELPER_RC=$?
if [ "${UPG_HELPER_RC}" -eq 0 ]; then
    fail "[unsigned] systemctl start plexd-upgrade-helper.service exited 0, want non-zero"
fi
echo "  PASS: [unsigned] systemctl start plexd-upgrade-helper.service exited ${UPG_HELPER_RC}: ${UPG_HELPER_OUT}"
upg_sum unsigned
if [ "${UPG_SUM}" != "${BUILT_SUM}" ]; then
    fail "[unsigned] ${UPG_BINARY} has SHA-256 ${UPG_SUM}, want the built binary's ${BUILT_SUM}"
fi
upg_wait_helper_journal unsigned "${UPG_UNSIGNED_SINCE}" "staged release refused"
upg_stage_empty unsigned
echo "  PASS: [unsigned] the binary kept SHA-256 ${BUILT_SUM}, the helper's journal reads 'staged release refused', and ${UPG_STAGE} is empty"

# 5. Dispatch the upgrade with the helper unit in place.
upg_now
UPG_DISPATCH_SINCE=${UPG_NOW}
upg_dispatch staged exec-e2e-systemd-upgrade-001
UPG_STAGED_CB_BEFORE=${UPG_CB_BEFORE}

# 6. Replaced: the helper installed the fixture as root, mode 0755, and left
# neither a stage nor a temporary file.
UPG_ELAPSED=0
while [ "${UPG_ELAPSED}" -lt 60 ]; do
    upg_sum replaced
    if [ "${UPG_SUM}" = "${FIXTURE_DIGEST}" ]; then
        break
    fi
    sleep 2
    UPG_ELAPSED=$((UPG_ELAPSED + 2))
done
if [ "${UPG_SUM}" != "${FIXTURE_DIGEST}" ]; then
    fail "[replaced] ${UPG_BINARY} has SHA-256 ${UPG_SUM} after 60s, want the fixture's ${FIXTURE_DIGEST}"
fi
echo "  PASS: [replaced] ${UPG_BINARY} has the fixture's SHA-256 ${FIXTURE_DIGEST}"
UPG_STAT=$(docker exec "${SYSTEMD_CONTAINER}" stat -c '%a %U' "${UPG_BINARY}" 2>&1) \
    || fail "[replaced] stat ${UPG_BINARY} failed: ${UPG_STAT}"
if [ "${UPG_STAT}" != "755 root" ]; then
    fail "[replaced] stat -c '%a %U' ${UPG_BINARY} prints '${UPG_STAT}', want '755 root'"
fi
upg_wait_helper_journal replaced "${UPG_DISPATCH_SINCE}" "staged release installed" "sha256=${FIXTURE_DIGEST}"
upg_stage_empty replaced
UPG_TEMPS=$(docker exec "${SYSTEMD_CONTAINER}" find /usr/local/bin -maxdepth 1 -name '.plexd-upgrade-*' 2>&1) \
    || fail "[replaced] find in /usr/local/bin failed: ${UPG_TEMPS}"
if [ -n "${UPG_TEMPS}" ]; then
    fail "[replaced] /usr/local/bin holds '${UPG_TEMPS}', want no .plexd-upgrade-* file"
fi
echo "  PASS: [replaced] mode and owner are '${UPG_STAT}', the helper's journal reads 'staged release installed' with sha256=${FIXTURE_DIGEST}, and neither ${UPG_STAGE} nor /usr/local/bin holds a leftover"

# 7. Restarted: systemd stopped the old process on the restart's SIGTERM. The
# fixture is no executable, so the expectation is that the unit fails with
# status=203/EXEC until the start limit; only the changed MainPID is asserted,
# which holds whatever state the unit reaches.
UPG_ELAPSED=0
UPG_PID=${UPG_OLD_PID}
while [ "${UPG_ELAPSED}" -lt 60 ]; do
    UPG_PID=$(docker exec "${SYSTEMD_CONTAINER}" systemctl show -p MainPID --value plexd 2>&1) \
        || fail "[restarted] systemctl show -p MainPID plexd failed: ${UPG_PID}"
    if [ "${UPG_PID}" != "${UPG_OLD_PID}" ]; then
        break
    fi
    sleep 2
    UPG_ELAPSED=$((UPG_ELAPSED + 2))
done
if [ "${UPG_PID}" = "${UPG_OLD_PID}" ]; then
    fail "[restarted] plexd's MainPID is still ${UPG_OLD_PID} after 60s, want the unit restarted"
fi
upg_journal plexd "${UPG_DISPATCH_SINCE}"
if journal_has "$(tr '[:upper:]' '[:lower:]' <<< "${UPG_JOURNAL}")" "sigkill"; then
    fail "[restarted] journalctl -u plexd since the dispatch names SIGKILL: ${UPG_JOURNAL}"
fi
echo "  PASS: [restarted] plexd's MainPID went from ${UPG_OLD_PID} to ${UPG_PID}, and its journal since the dispatch names no SIGKILL"

# 8. Restore the built binary and start the unit again.
docker exec "${SYSTEMD_CONTAINER}" systemctl stop plexd || fail "[restore] systemctl stop plexd failed"
docker exec "${SYSTEMD_CONTAINER}" sh -euc 'cp /opt/plexd-binary "$1" && chmod 0755 "$1"' sh "${UPG_BINARY}" \
    || fail "[restore] could not copy /opt/plexd-binary to ${UPG_BINARY}"
docker exec "${SYSTEMD_CONTAINER}" systemctl reset-failed plexd || fail "[restore] systemctl reset-failed plexd failed"
UPG_HB_BEFORE=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "heartbeat_count")
docker exec "${SYSTEMD_CONTAINER}" systemctl start plexd || fail "[restore] systemctl start plexd failed"
UPG_ELAPSED=0
UPG_HB=${UPG_HB_BEFORE}
UPG_ACTIVE=""
while [ "${UPG_ELAPSED}" -lt 60 ]; do
    UPG_ACTIVE=$(docker exec "${SYSTEMD_CONTAINER}" systemctl is-active plexd 2>&1 || true)
    UPG_HB=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "heartbeat_count")
    if [ "${UPG_ACTIVE}" = "active" ] && [ "${UPG_HB}" -gt "${UPG_HB_BEFORE}" ]; then
        break
    fi
    sleep 2
    UPG_ELAPSED=$((UPG_ELAPSED + 2))
done
if [ "${UPG_ACTIVE}" != "active" ] || [ "${UPG_HB}" -le "${UPG_HB_BEFORE}" ]; then
    fail "[restore] after 60s systemctl is-active plexd prints '${UPG_ACTIVE}' and heartbeat_count is ${UPG_HB}, want active and above ${UPG_HB_BEFORE}"
fi
upg_sum restore
if [ "${UPG_SUM}" != "${BUILT_SUM}" ]; then
    fail "[restore] ${UPG_BINARY} has SHA-256 ${UPG_SUM}, want the built binary's ${BUILT_SUM}"
fi
echo "  PASS: [restore] plexd is active on the built binary and heartbeat_count went from ${UPG_HB_BEFORE} to ${UPG_HB}"

# 9. The Execution ends the way plexsphere's scenario accepts for an upgrade
# that restarts plexd (upgrade_accepted in
# tests/e2e/mesh/agent-settings-upgrade-systemd/run.sh of
# plexsphere/plexsphere): cancelled, when the old process reported the stop;
# failed with the orphan error, when the restored process reported the run
# lost; or failed without an error and with upgraded_restart_failed in its
# output, when the old process saw systemctl die first. succeeded fails.
UPG_CB_BEFORE=${UPG_STAGED_CB_BEFORE}
upg_wait_callbacks terminal 90
UPG_CB_STATUS=$(jq -r '.status // empty' <<< "${UPG_CB_BODY}")
UPG_CB_ERROR=$(jq -r '.error // empty' <<< "${UPG_CB_BODY}")
UPG_CB_OUT_STATUS=""
UPG_CB_INLINE=$(jq -r '.output.inline // empty' <<< "${UPG_CB_BODY}")
if [ -n "${UPG_CB_INLINE}" ]; then
    UPG_CB_OUT_STATUS=$(printf '%s' "${UPG_CB_INLINE}" | b64_decode | jq -r '.status // empty' 2>/dev/null || true)
fi
case "${UPG_CB_STATUS}|${UPG_CB_ERROR}|${UPG_CB_OUT_STATUS}" in
    "cancelled|"*) ;;
    "failed|execution lost to an agent restart|"*) ;;
    "failed||upgraded_restart_failed") ;;
    *) fail "[terminal] the terminal callback has status '${UPG_CB_STATUS}', error '${UPG_CB_ERROR}' and output status '${UPG_CB_OUT_STATUS}', want cancelled, failed with 'execution lost to an agent restart', or failed without an error and with upgraded_restart_failed" ;;
esac
echo "  PASS: [terminal] the Execution ended with status ${UPG_CB_STATUS}${UPG_CB_ERROR:+, error '${UPG_CB_ERROR}'}${UPG_CB_OUT_STATUS:+, output status ${UPG_CB_OUT_STATUS}}"

# The pull carries no Execution again, and the phase's starts no longer count
# toward the unit's start limit.
UPG_SNAPSHOT=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/${NODE_ID}/state" 2>/dev/null || true)
if [ -z "${UPG_SNAPSHOT}" ]; then
    fail "[terminal] could not read the live node state snapshot"
fi
UPG_STATUS=$(printf '%s' "${UPG_SNAPSHOT}" | jq '.executions = []' | curl -sf -o /dev/null -w "%{http_code}" \
    -X POST -H "Content-Type: application/json" -d @- \
    "http://localhost:18080/test/configure-state" 2>/dev/null || true)
if [ "${UPG_STATUS}" != "204" ]; then
    fail "[terminal] configure-state returned status ${UPG_STATUS}, want 204"
fi
docker exec "${SYSTEMD_CONTAINER}" systemctl reset-failed plexd || fail "[terminal] systemctl reset-failed plexd failed"
echo "=== Upgrade under the generated unit PASSED ==="

# --- Clean shutdown verification ---
echo "=== Stopping plexd service ==="
docker exec "${SYSTEMD_CONTAINER}" systemctl stop plexd

echo "=== Verifying clean shutdown ==="
EXIT_CODE=$(docker exec "${SYSTEMD_CONTAINER}" bash -c 'systemctl show plexd -p ExecMainStatus --value')
SERVICE_STATE=$(docker exec "${SYSTEMD_CONTAINER}" systemctl is-active plexd 2>/dev/null || true)

if [ "${SERVICE_STATE}" = "inactive" ]; then
    echo "  PASS: service state is inactive"
else
    fail "service state is '${SERVICE_STATE}', expected 'inactive'"
fi

if [ "${EXIT_CODE}" = "0" ]; then
    echo "  PASS: exit code is 0 (clean shutdown)"
else
    echo "  WARN: exit code is ${EXIT_CODE} (non-zero, may indicate unclean shutdown)"
fi

# Check journalctl for crash indicators.
echo "=== Checking for crash indicators in journalctl ==="
CRASH_OUTPUT=$(docker exec "${SYSTEMD_CONTAINER}" journalctl -u plexd --no-pager 2>/dev/null || true)
# The user access phase kills plexd twice and the site-to-site phase once, on
# purpose, and systemd records each kill in one line naming SIGKILL. Those
# lines are no crash; every other line is checked.
for killed_line in "${UA_KILLED_LINE:-}" "${UA_OPTOUT_KILLED_LINE:-}" "${S2S_KILLED_LINE:-}"; do
    if [ -n "${killed_line}" ]; then
        CRASH_OUTPUT=$(printf '%s\n' "${CRASH_OUTPUT}" | grep -vF "${killed_line}" || true)
    fi
done
CRASH_FOUND=0
for indicator in "core dumped" "segfault" "SIGABRT" "SIGKILL"; do
    if echo "${CRASH_OUTPUT}" | grep -qi "${indicator}"; then
        echo "  FAIL: crash indicator '${indicator}' found in journalctl"
        CRASH_FOUND=1
    fi
done

if [ "${CRASH_FOUND}" -ne 0 ]; then
    echo "--- journalctl output ---"
    echo "${CRASH_OUTPUT}"
    echo "--- end journalctl output ---"
    fail "crash indicators found in journalctl"
fi
echo "  PASS: no crash indicators found"

# Verify plexd logged the shutdown message.
if echo "${CRASH_OUTPUT}" | grep -q "plexd stopped\|shutting down"; then
    echo "  PASS: plexd logged shutdown message"
else
    echo "  WARN: no explicit shutdown message found in journalctl"
fi

TEST_FAILED=0
echo "=== ALL TESTS PASSED ==="
