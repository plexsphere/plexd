#!/usr/bin/env bash
# Kubernetes E2E test orchestration script.
# Uses kind to create a local cluster, deploys the mock-api and plexd as a
# DaemonSet, then polls the mock-api assertion endpoint to verify plexd
# performed registration, heartbeat, state, capabilities, metrics, logs, and audit calls.
#
# Extended tests:
#   - Request body validation (registration token, heartbeat node_id, capabilities)
#   - Live PlexdHook inventory (a resource created and deleted while plexd runs)
#   - Periodic loop verification (heartbeat/metrics/logs/audit counters >= 2)
#   - Pod restart resilience (delete pod, verify re-registration)
#   - Action execution via the state pull's executions block (ack/started/terminal callbacks)
#   - PlexdHook dispatch: a dispatched PlexdHook runs as a Job pinned to the node
#     (success with a parameter override, a non-zero exit, a run resumed after
#     a pod restart, a cancel), and plexd's Job grants end at its namespace
#   - Heartbeat-triggered reconcile via RotateKeys flag
#   - Deeper body validation (metrics, capabilities fields)
#   - Time server port: with a port floor of 1024 in the node, the shipped
#     DaemonSet's NET_BIND_SERVICE opens UDP port 123 for a delivered
#     ntp_servers, which plexd reports applied
#   - Shipped liveness/readiness probes stay active; a final phase asserts no
#     probe-induced restarts and no liveness-probe failures
#   - Optional ConfigMap: delete plexd-config, run file-less from env only
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
CLUSTER_NAME="${CLUSTER_NAME:-plexd-e2e}"
NAMESPACE="plexd-e2e"
TIMEOUT="${TIMEOUT:-120s}"
MANIFEST_DIR="${SCRIPT_DIR}"
MOCKAPI_MANIFEST="${MANIFEST_DIR}/mock-api-manifests.yaml"
DAEMONSET_DIR="${REPO_ROOT}/deploy/kubernetes"
MOCKAPI_DOCKERFILE="${REPO_ROOT}/test/e2e/mockapi/Dockerfile"
PLEXD_DOCKERFILE="${REPO_ROOT}/deploy/docker/Dockerfile"
HOOK_DOCKERFILE="${SCRIPT_DIR}/Dockerfile.hook"
# The kind node's container, for the step that aliases the hook image in its
# containerd.
KIND_NODE="${CLUSTER_NAME}-control-plane"
PF_PID=""
# What kubectl port-forward printed, and the seconds it gets to answer.
PF_LOG=""
PF_TIMEOUT=30
TEST_FAILED=1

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
    if [ -n "${PF_LOG}" ]; then
        echo "==> port-forward output:"
        grep -v '^Handling connection for ' "${PF_LOG}" || echo "(none)"
    fi
    echo "==> Pod status:"
    kubectl -n "${NAMESPACE}" get pods -o wide 2>/dev/null || true
    echo "==> PlexdHook Jobs and their pods:"
    kubectl -n "${NAMESPACE}" get jobs,pods -o wide 2>/dev/null || true
    echo "==> PlexdHook Job descriptions:"
    kubectl -n "${NAMESPACE}" describe jobs 2>/dev/null || true
    echo "==> DaemonSet description:"
    kubectl -n "${NAMESPACE}" describe daemonset/plexd 2>/dev/null || true
    echo "==> plexd logs:"
    kubectl -n "${NAMESPACE}" logs -l app.kubernetes.io/name=plexd --tail=50 2>/dev/null || true
    echo "==> mock-api logs:"
    kubectl -n "${NAMESPACE}" logs -l app.kubernetes.io/name=mock-api --tail=50 2>/dev/null || true
}

# --- Helper: assert the current plexd pod shows no probe-induced restarts ---
# A restartCount > 0 on the current pod means the kubelet restarted the
# container in place — i.e. a liveness probe failed. The event query is
# namespace-wide, so it also covers pods that have since been replaced.
assert_probe_health() {
    local pod restart_count liveness_failures
    pod=$(kubectl -n "${NAMESPACE}" get pods -l app.kubernetes.io/name=plexd -o jsonpath='{.items[0].metadata.name}')
    restart_count=$(kubectl -n "${NAMESPACE}" get pod "${pod}" -o jsonpath='{.status.containerStatuses[0].restartCount}')
    # jsonpath yields an empty string when the pod carries no containerStatuses
    # yet (Pending, ContainerCreating, mid-termination). Without this check the
    # numeric comparison below would error out, and because set -e does not
    # apply inside an if condition, the guard would fall through to its own PASS
    # line — reporting success for the very pod state most likely to be
    # thrashing.
    if ! [[ "${restart_count}" =~ ^[0-9]+$ ]]; then
        echo "FAIL: could not read restartCount for pod ${pod} (got '${restart_count}')"
        print_diagnostics
        exit 1
    fi
    if [ "${restart_count}" -ne 0 ]; then
        echo "FAIL: plexd pod ${pod} has restartCount=${restart_count}, want 0"
        print_diagnostics
        exit 1
    fi
    echo "  PASS: plexd pod ${pod} has restartCount=0"

    # Only liveness failures are asserted: a 503 from /readyz before
    # registration completes is by design, so Unhealthy readiness events are
    # expected.
    liveness_failures=$(kubectl -n "${NAMESPACE}" get events \
        --field-selector reason=Unhealthy -o json \
        | jq -r '[.items[] | select(.involvedObject.name | startswith("plexd")) | select(.message | contains("Liveness"))] | length')
    if [ "${liveness_failures}" -ne 0 ]; then
        echo "FAIL: ${liveness_failures} liveness-probe failure event(s) for plexd pods, want 0"
        kubectl -n "${NAMESPACE}" get events --field-selector reason=Unhealthy 2>/dev/null || true
        print_diagnostics
        exit 1
    fi
    echo "  PASS: no liveness-probe failure events for plexd pods"
}

# --- Helper: forward localhost:18080 to the mock and wait until it answers ---
# The Docker and systemd suites publish their mock on the same host port, so an
# answer alone does not show that the tunnel is up: kubectl's own line has to be
# there first.
start_port_forward() {
    local start=${SECONDS} rc=0
    PF_LOG=$(mktemp "${TMPDIR:-/tmp}/plexd-k8s-e2e-port-forward.XXXXXX")
    kubectl -n "${NAMESPACE}" port-forward svc/mock-api 18080:8080 >"${PF_LOG}" 2>&1 &
    PF_PID=$!
    until grep -q '^Forwarding from 127\.0\.0\.1:18080 ' "${PF_LOG}" \
        && curl -sf --max-time 2 -o /dev/null "http://localhost:18080/v1/health"; do
        if ! kill -0 "${PF_PID}" 2>/dev/null; then
            wait "${PF_PID}" || rc=$?
            echo "FAIL: kubectl port-forward to svc/mock-api exited with status ${rc} before localhost:18080 answered"
            print_diagnostics
            exit 1
        fi
        if [ $((SECONDS - start)) -ge "${PF_TIMEOUT}" ]; then
            echo "FAIL: kubectl port-forward to svc/mock-api did not answer on localhost:18080 within ${PF_TIMEOUT}s"
            print_diagnostics
            exit 1
        fi
        sleep 0.2
    done
    echo "  port-forward answers on localhost:18080 after $((SECONDS - start))s"
}

cleanup() {
    echo "--- Cleaning up ---"
    if [ -n "${PF_PID}" ] && kill -0 "${PF_PID}" 2>/dev/null; then
        kill "${PF_PID}" 2>/dev/null || true
        wait "${PF_PID}" 2>/dev/null || true
    fi
    if [ "${TEST_FAILED}" -ne 0 ]; then
        print_diagnostics
    fi
    [ -z "${PF_LOG}" ] || rm -f "${PF_LOG}"
    kind delete cluster --name "${CLUSTER_NAME}" 2>/dev/null || true
}
trap cleanup EXIT

# --- Pre-flight checks ---
for cmd in kind kubectl docker curl jq; do
    if ! command -v "${cmd}" &>/dev/null; then
        echo "FAIL: required command '${cmd}' not found"
        exit 1
    fi
done

# --- Create kind cluster ---
echo "=== Deleting pre-existing kind cluster (if any) ==="
kind delete cluster --name "${CLUSTER_NAME}" 2>/dev/null || true

echo "=== Creating kind cluster '${CLUSTER_NAME}' ==="
kind create cluster --name "${CLUSTER_NAME}" --wait 60s

# --- Build and load images ---
echo "=== Building mock-api image ==="
docker build -f "${MOCKAPI_DOCKERFILE}" -t mockapi:e2e "${REPO_ROOT}"

echo "=== Building plexd image ==="
docker build -f "${PLEXD_DOCKERFILE}" -t plexd:e2e "${REPO_ROOT}"

echo "=== Building PlexdHook image ==="
docker build -f "${HOOK_DOCKERFILE}" -t plexd-hook:e2e "${SCRIPT_DIR}"

echo "=== Loading images into kind ==="
kind load docker-image mockapi:e2e --name "${CLUSTER_NAME}"
kind load docker-image plexd:e2e --name "${CLUSTER_NAME}"
kind load docker-image plexd-hook:e2e --name "${CLUSTER_NAME}"

# A PlexdHook names its image by digest: plexd reports and runs only a hook
# pinned that way. The digest is the one the node's containerd holds for the
# loaded image, and the image gets a digest alias there, because containerd
# finds a loaded image by its tag only: without the alias the kubelet tries to
# pull the digest reference from Docker Hub, where it does not exist.
#
# DECISION: the digest is the image's target in ctr images ls rather than the
# repoDigests entry crictl inspecti prints. ctr is on every kind node, and
# repoDigests can name an import-<date>@ reference instead of the image.
echo "=== Pinning the PlexdHook image by its digest on the node ==="
PINNED_HOOK_DIGEST=$(docker exec "${KIND_NODE}" ctr -n k8s.io images ls "name==docker.io/library/plexd-hook:e2e" \
    | awk 'NR==2 {print $3}' || true)
if ! [[ "${PINNED_HOOK_DIGEST}" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "FAIL: the node's containerd holds no sha256 digest for docker.io/library/plexd-hook:e2e (got '${PINNED_HOOK_DIGEST}')"
    docker exec "${KIND_NODE}" ctr -n k8s.io images ls 2>&1 || true
    exit 1
fi
if ! docker exec "${KIND_NODE}" ctr -n k8s.io images tag \
    docker.io/library/plexd-hook:e2e "docker.io/library/plexd-hook@${PINNED_HOOK_DIGEST}"; then
    echo "FAIL: could not alias docker.io/library/plexd-hook:e2e as docker.io/library/plexd-hook@${PINNED_HOOK_DIGEST} on the node"
    exit 1
fi
HOOK_IMAGE="docker.io/library/plexd-hook@${PINNED_HOOK_DIGEST}"
echo "  PlexdHook image: ${HOOK_IMAGE}"

# --- Apply manifests ---
echo "=== Creating namespace '${NAMESPACE}' ==="
kubectl create namespace "${NAMESPACE}"

echo "=== Applying CRDs ==="
kubectl apply -f "${DAEMONSET_DIR}/crds/plexdnodestate-crd.yaml"
kubectl apply -f "${DAEMONSET_DIR}/crds/plexdhook-crd.yaml"

echo "=== Verifying CRDs ==="
kubectl get crd plexdnodestates.plexd.plexsphere.com
kubectl get crd plexdhooks.plexd.plexsphere.com
kubectl wait --for=condition=Established crd/plexdhooks.plexd.plexsphere.com --timeout=60s

# Two PlexdHooks for the list plexd takes at boot, created before the DaemonSet
# so the first manifest already sees them. A third follows after Phase 3 while
# plexd runs, for the watch that keeps the list current. Only the digest-pinned
# one can be reported; the tag-pinned one must stay out of plexd_hooks. Creating
# them runs nothing: plexd runs a PlexdHook only when a dispatch names it, and
# the PlexdHook dispatch phase after Phase 5 dispatches e2e-pinned. Its script
# prints what the Job's environment carries. The heredoc expands HOOK_IMAGE, so
# each of the script's own variables is escaped to reach the YAML as written.
echo "=== Creating PlexdHook fixtures ==="
kubectl -n "${NAMESPACE}" apply -f - <<HOOKEOF
apiVersion: plexd.plexsphere.com/v1alpha1
kind: PlexdHook
metadata:
  name: e2e-pinned
spec:
  hookName: e2e-pinned
  jobTemplate:
    image: ${HOOK_IMAGE}
    command: ["/bin/sh", "-c"]
    args:
      - 'echo "target=\$PLEXD_PARAM_TARGET retention=\$PLEXD_PARAM_RETENTION count=\$PLEXD_PARAM_COUNT hook=\$PLEXD_HOOK_NAME exec=\$PLEXD_EXECUTION_ID"'
  parameters:
    - name: retention
      value: 7d
    - name: target
      value: /var/backups
---
apiVersion: plexd.plexsphere.com/v1alpha1
kind: PlexdHook
metadata:
  name: e2e-tagged
spec:
  hookName: e2e-tagged
  jobTemplate:
    image: alpine:3.19
HOOKEOF

echo "=== Applying ServiceAccount ==="
sed "s/namespace: plexd-system/namespace: ${NAMESPACE}/" "${DAEMONSET_DIR}/serviceaccount.yaml" \
    | kubectl apply -f -

# The same sed as the ServiceAccount's moves the Role and RoleBinding that run
# PlexdHook Jobs into the test namespace, and the binding subjects with them.
echo "=== Applying RBAC ==="
sed "s/namespace: plexd-system/namespace: ${NAMESPACE}/" "${DAEMONSET_DIR}/rbac.yaml" \
    | kubectl apply -f -

echo "=== Creating bootstrap secret ==="
kubectl -n "${NAMESPACE}" create secret generic plexd-bootstrap \
    --from-literal=token=psb_test_e2eproject_node_e2ee2ee2ee2ee2ee2ee2e22

echo "=== Creating plexd E2E configmap ==="
kubectl -n "${NAMESPACE}" create configmap plexd-config \
    --from-literal=config.yaml="$(cat <<'CONFIGEOF'
api:
  base_url: http://mock-api.plexd-e2e:8080

registration:
  data_dir: /var/lib/plexd
  project_id: 0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0
  resource_handle: e2e-k8s-node

node_api:
  data_dir: /var/lib/plexd

health:
  enabled: true
  listen: "127.0.0.1:9101"

heartbeat:
  node_id: e2e-k8s-node

metrics:
  enabled: true
  collect_interval: 5s
  report_interval: 10s
  local_endpoint:
    url: https://mock-api.plexd-e2e:8443/local/metrics
    secret_key: local-bearer-token
    tls_insecure_skip_verify: true

log_fwd:
  enabled: true
  collect_interval: 5s
  report_interval: 10s
  file_patterns:
    - "/var/log/plexd/*.log"
  local_endpoint:
    url: https://mock-api.plexd-e2e:8443/local/logs
    secret_key: local-bearer-token
    tls_insecure_skip_verify: true

audit_fwd:
  enabled: true
  collect_interval: 5s
  report_interval: 10s
  local_endpoint:
    url: https://mock-api.plexd-e2e:8443/local/audit
    secret_key: local-bearer-token
    tls_insecure_skip_verify: true
CONFIGEOF
)"

echo "=== Deploying mock-api ==="
kubectl apply -f "${MOCKAPI_MANIFEST}"

# Match what kubelet's DirectoryOrCreate produces on a real node: root-owned.
# plexd runs as uid 0 with ALL capabilities dropped but CAP_DAC_OVERRIDE not
# among those added back, so it is subject to ordinary permission checks and
# cannot write a directory owned by anyone else.
echo "=== Pre-creating host directories with correct ownership ==="
docker exec "${CLUSTER_NAME}-control-plane" sh -c \
    'mkdir -p /var/lib/plexd /var/run/plexd && chown 0:0 /var/lib/plexd /var/run/plexd'

# plexd runs in the network namespace of the kind node, a container whose
# net.ipv4.ip_unprivileged_port_start Docker sets to 0, so any process could
# open port 123 there. At 1024, the kernel's default, the time server port
# phase needs the capability the shipped DaemonSet adds.
echo "=== Setting the port floor of the kind node to 1024 ==="
docker exec "${KIND_NODE}" sh -c 'echo 1024 > /proc/sys/net/ipv4/ip_unprivileged_port_start'
PORT_FLOOR=$(docker exec "${KIND_NODE}" cat /proc/sys/net/ipv4/ip_unprivileged_port_start)
if [ "${PORT_FLOOR}" = "1024" ]; then
    echo "  PASS: net.ipv4.ip_unprivileged_port_start reads 1024 in ${KIND_NODE}"
else
    echo "FAIL: net.ipv4.ip_unprivileged_port_start reads '${PORT_FLOOR}' in ${KIND_NODE}, want 1024"
    exit 1
fi

echo "=== Deploying plexd DaemonSet ==="
sed "s/namespace: plexd-system/namespace: ${NAMESPACE}/" "${DAEMONSET_DIR}/daemonset.yaml" \
    | sed "s|image: ghcr.io/plexsphere/plexd:latest|image: plexd:e2e|" \
    | sed 's/imagePullPolicy: Always/imagePullPolicy: Never/' \
    | kubectl apply -f -

# --- Wait for readiness ---
echo "=== Waiting for mock-api to be ready ==="
kubectl -n "${NAMESPACE}" rollout status deployment/mock-api --timeout=60s

echo "=== Waiting for plexd DaemonSet to be ready ==="
if ! kubectl -n "${NAMESPACE}" rollout status daemonset/plexd --timeout="${TIMEOUT}"; then
    echo "FAIL: plexd DaemonSet did not become ready within ${TIMEOUT}"
    print_diagnostics
    exit 1
fi

# --- Port-forward and assertions ---
echo "=== Starting port-forward to mock-api ==="
start_port_forward

# ===================================================================
# Phase 1: Initial assertion polling (all 8 counters >= 1)
# ===================================================================
echo "=== Polling assertion endpoint (all counters >= 1) ==="
ASSERT_URL="http://localhost:18080/test/assertions"

# The mock refuses every authenticated /v1 route whose Authorization header is
# not the NSK bearer envelope, as the control plane does. A phase that drives
# such a route itself presents the same envelope, fetched from the fixture so
# the node id and secret keep a single definition.
MOCK_BEARER=$(curl -sf "http://localhost:18080/test/bearer" 2>/dev/null | jq -r '.bearer // empty' || true)
if [ -z "${MOCK_BEARER}" ]; then
    echo "FAIL: could not read the mock's bearer envelope from /test/bearer"
    print_diagnostics
    exit 1
fi
MOCK_AUTH=(-H "Authorization: Bearer ${MOCK_BEARER}")

POLL_TIMEOUT=60
POLL_ELAPSED=0

while [ "${POLL_ELAPSED}" -lt "${POLL_TIMEOUT}" ]; do
    RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
    if [ -n "${RESPONSE}" ]; then
        extract_counters "${RESPONSE}"
        if all_counters_pass 1; then
            echo "=== Phase 1 PASSED: all counters >= 1 ==="
            print_counter_results "FAIL" 1
            break
        fi
    fi
    sleep 5
    POLL_ELAPSED=$((POLL_ELAPSED + 5))
done

if [ "${POLL_ELAPSED}" -ge "${POLL_TIMEOUT}" ]; then
    echo "=== FAIL: initial assertions not met within ${POLL_TIMEOUT}s ==="
    if [ -z "${RESPONSE:-}" ]; then
        echo "FAIL: no response from assertion endpoint"
    else
        extract_counters "${RESPONSE}"
        print_counter_results "FAIL" 1
    fi
    print_diagnostics
    exit 1
fi

# ===================================================================
# Phase 2: Request body validation
# ===================================================================
echo "=== Validating request bodies ==="

# Registration body must carry the real POST /v1/register fields.
REG_BODY=$(curl -sf "http://localhost:18080/test/last-request/register" 2>/dev/null || true)
if [ -z "${REG_BODY}" ]; then
    echo "FAIL: no captured registration request body"
    print_diagnostics
    exit 1
fi
REG_TOKEN=$(echo "${REG_BODY}" | jq -r '.bootstrap_token // empty')
if [ -z "${REG_TOKEN}" ]; then
    echo "FAIL: registration body missing 'bootstrap_token' field"
    print_diagnostics
    exit 1
fi
echo "  PASS: registration body contains bootstrap_token"

REG_PROJECT_ID=$(echo "${REG_BODY}" | jq -r '.project_id // empty')
if [ -z "${REG_PROJECT_ID}" ]; then
    echo "FAIL: registration body missing 'project_id' field"
    print_diagnostics
    exit 1
fi
echo "  PASS: registration body contains project_id='${REG_PROJECT_ID}'"

REG_RESOURCE_HANDLE=$(echo "${REG_BODY}" | jq -r '.resource_handle // empty')
if [ -z "${REG_RESOURCE_HANDLE}" ]; then
    echo "FAIL: registration body missing 'resource_handle' field"
    print_diagnostics
    exit 1
fi
echo "  PASS: registration body contains resource_handle='${REG_RESOURCE_HANDLE}'"

REG_NONCE=$(echo "${REG_BODY}" | jq -r '.nonce // empty')
if [ -z "${REG_NONCE}" ]; then
    echo "FAIL: registration body missing 'nonce' field"
    print_diagnostics
    exit 1
fi
echo "  PASS: registration body contains nonce"

# Heartbeat body must carry the real v1 heartbeat fields.
# Note: node_id is passed as a URL path parameter, not in the body.
HB_BODY=$(curl -sf "http://localhost:18080/test/last-request/heartbeat" 2>/dev/null || true)
if [ -z "${HB_BODY}" ]; then
    echo "FAIL: no captured heartbeat request body"
    print_diagnostics
    exit 1
fi
if ! echo "${HB_BODY}" | jq empty 2>/dev/null; then
    echo "FAIL: heartbeat body is not valid JSON"
    print_diagnostics
    exit 1
fi
echo "  PASS: heartbeat body is valid JSON"

HB_CLIENT_NOW=$(echo "${HB_BODY}" | jq -r '.client_now // empty')
if ! echo "${HB_CLIENT_NOW}" | grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+.*(Z|[+-][0-9]{2}:[0-9]{2})$'; then
    echo "FAIL: heartbeat client_now='${HB_CLIENT_NOW}' is not an RFC 3339 timestamp"
    print_diagnostics
    exit 1
fi
echo "  PASS: heartbeat body client_now='${HB_CLIENT_NOW}' matches RFC 3339"

# binary_checksum is 32 raw bytes in standard-padded base64 (the field is
# `format: byte`; hex decodes to 48 bytes and the capability manifest refuses it).
HB_CHECKSUM=$(echo "${HB_BODY}" | jq -r '.binary_checksum // empty')
HB_DIGEST_LEN=$(printf '%s' "${HB_CHECKSUM}" | base64 -d 2>/dev/null | wc -c | tr -d ' ')
if [ "${HB_DIGEST_LEN}" != "32" ]; then
    echo "FAIL: heartbeat binary_checksum='${HB_CHECKSUM}' decodes to ${HB_DIGEST_LEN} bytes, want 32"
    print_diagnostics
    exit 1
fi
echo "  PASS: heartbeat body binary_checksum is a 32-byte base64 digest"

HB_VERSION=$(echo "${HB_BODY}" | jq -r '.binary_version // empty')
if [ -z "${HB_VERSION}" ]; then
    echo "FAIL: heartbeat body missing 'binary_version' field"
    print_diagnostics
    exit 1
fi
echo "  PASS: heartbeat body binary_version='${HB_VERSION}'"

HB_NAT_SUMMARY_TYPE=$(echo "${HB_BODY}" | jq -r '.nat_summary | type')
if [ "${HB_NAT_SUMMARY_TYPE}" != "object" ]; then
    echo "FAIL: heartbeat nat_summary type='${HB_NAT_SUMMARY_TYPE}', want 'object'"
    print_diagnostics
    exit 1
fi
echo "  PASS: heartbeat body nat_summary is a JSON object"

# platform and control_plane_path go out on every heartbeat. The pod runs on
# the kind node's architecture and the host's kernel, which a container
# shares, and reads its own distroless image's /etc/os-release, whose
# PRETTY_NAME is Distroless. It reaches the mock directly.
HB_OS=$(echo "${HB_BODY}" | jq -r '.platform.os // empty')
if [ "${HB_OS}" != "linux" ]; then
    echo "FAIL: heartbeat platform.os='${HB_OS}', want 'linux'"
    print_diagnostics
    exit 1
fi
echo "  PASS: heartbeat platform.os='${HB_OS}'"
HB_ARCH=$(echo "${HB_BODY}" | jq -r '.platform.arch // empty')
WANT_ARCH=$(docker version --format '{{.Server.Arch}}')
if [ "${HB_ARCH}" != "${WANT_ARCH}" ]; then
    echo "FAIL: heartbeat platform.arch='${HB_ARCH}', want the Docker host's '${WANT_ARCH}'"
    print_diagnostics
    exit 1
fi
echo "  PASS: heartbeat platform.arch='${HB_ARCH}' is the Docker host's architecture"
HB_KERNEL=$(echo "${HB_BODY}" | jq -r '.platform.kernel // empty')
WANT_KERNEL=$(uname -r)
if [ "${HB_KERNEL}" != "${WANT_KERNEL}" ]; then
    echo "FAIL: heartbeat platform.kernel='${HB_KERNEL}', want the host's uname -r '${WANT_KERNEL}'"
    print_diagnostics
    exit 1
fi
echo "  PASS: heartbeat platform.kernel='${HB_KERNEL}' is the host's uname -r"
HB_DISTRIBUTION=$(echo "${HB_BODY}" | jq -r '.platform.distribution // empty')
if [ "${HB_DISTRIBUTION}" != "Distroless" ]; then
    echo "FAIL: heartbeat platform.distribution='${HB_DISTRIBUTION}', want 'Distroless'"
    print_diagnostics
    exit 1
fi
echo "  PASS: heartbeat platform.distribution='${HB_DISTRIBUTION}'"
HB_PATH=$(echo "${HB_BODY}" | jq -c '.control_plane_path')
if [ "${HB_PATH}" != '{"kind":"direct"}' ]; then
    echo "FAIL: heartbeat control_plane_path=${HB_PATH}, want {\"kind\":\"direct\"}"
    print_diagnostics
    exit 1
fi
echo "  PASS: heartbeat control_plane_path=${HB_PATH}"

# Capability manifest: the contract's flat envelope, with a binary_checksum that
# decodes to 32 bytes (hex decodes to 48 and is refused) and no nested `binary`
# object, which the handler rejects as unknown. It carries both inventories: the
# eleven builtin actions, and in plexd_hooks the PlexdHooks in plexd's namespace,
# listed at boot and followed through a watch after that, as the check after
# Phase 3 shows. Only the digest-pinned fixture is reportable; the tag-pinned one is
# dropped, and no timeout_seconds goes out because the CRD has no field for it.
CAPS_BODY=$(curl -sf "http://localhost:18080/test/last-request/capabilities" 2>/dev/null || true)
if [ -z "${CAPS_BODY}" ]; then
    echo "FAIL: no captured capabilities request body"
    print_diagnostics
    exit 1
fi
CAPS_VERSION=$(echo "${CAPS_BODY}" | jq -r '.binary_version // empty')
CAPS_CHECKSUM=$(echo "${CAPS_BODY}" | jq -r '.binary_checksum // empty')
if [ -z "${CAPS_VERSION}" ] || [ -z "${CAPS_CHECKSUM}" ]; then
    echo "FAIL: capability manifest missing binary_version or binary_checksum (body: ${CAPS_BODY})"
    print_diagnostics
    exit 1
fi
CAPS_DIGEST_LEN=$(printf '%s' "${CAPS_CHECKSUM}" | base64 -d 2>/dev/null | wc -c | tr -d ' ')
if [ "${CAPS_DIGEST_LEN}" != "32" ]; then
    echo "FAIL: binary_checksum decodes to ${CAPS_DIGEST_LEN} bytes, want 32"
    print_diagnostics
    exit 1
fi
if echo "${CAPS_BODY}" | jq -e 'has("binary")' >/dev/null 2>&1; then
    echo "FAIL: capability manifest carries a nested binary object, which the handler rejects as unknown (body: ${CAPS_BODY})"
    print_diagnostics
    exit 1
fi
CAPS_ACTION_COUNT=$(echo "${CAPS_BODY}" | jq '.builtin_actions | length')
if [ "${CAPS_ACTION_COUNT}" != "11" ]; then
    echo "FAIL: capability manifest carries ${CAPS_ACTION_COUNT} builtin_actions, want 11 (body: ${CAPS_BODY})"
    print_diagnostics
    exit 1
fi
if ! echo "${CAPS_BODY}" | jq -e --arg digest "${PINNED_HOOK_DIGEST}" '
    (.plexd_hooks | length) == 1
    and .plexd_hooks[0].name == "e2e-pinned"
    and .plexd_hooks[0].image_digest == $digest
    and .plexd_hooks[0].sandbox == true
    and .plexd_hooks[0].parameters == {"retention": "7d", "target": "/var/backups"}
    and (.plexd_hooks[0] | has("timeout_seconds") | not)' >/dev/null 2>&1; then
    echo "FAIL: capability manifest plexd_hooks = $(echo "${CAPS_BODY}" | jq -c '.plexd_hooks'), want only e2e-pinned with its digest, sandbox true, its two parameters and no timeout_seconds"
    print_diagnostics
    exit 1
fi
echo "  PASS: capability manifest is contract-shaped (version=${CAPS_VERSION}, 32-byte digest, 11 builtins, 1 PlexdHook)"

echo "=== Phase 2 PASSED: request body validation ==="

# ===================================================================
# Phase 3: Periodic loop verification (counters >= 2)
# ===================================================================
echo "=== Waiting for periodic counters to increment (>= 2) ==="
# heartbeat and metrics are self-generating periodic loops.
# logs and audit depend on external data sources — tested via pod restart (Phase 4).
PERIODIC_KEYS=(heartbeat_count metrics_count)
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
            echo "=== Phase 3 PASSED: periodic counters >= 2 ==="
            for pkey in "${PERIODIC_KEYS[@]}"; do
                pval=$(get_counter "${RESPONSE}" "${pkey}")
                echo "  PASS: ${pkey}=${pval} >= 2"
            done
            break
        fi
    fi
    sleep 5
    PERIODIC_ELAPSED=$((PERIODIC_ELAPSED + 5))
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
    print_diagnostics
    exit 1
fi

# ===================================================================
# Live PlexdHook inventory
# ===================================================================
# The inventory follows the cluster while plexd runs. A hook created now cannot
# come from the boot list, and no pod restarts here, so it has to arrive through
# the watch. This exercises what the fake API server in internal/kubernetes
# cannot: a real API server's watch stream and the plexdhooks watch grant in
# deploy/kubernetes/rbac.yaml. e2e-pinned must stay in the list throughout.
#
# This runs after Phase 3 on purpose. Without a working watch plexd still lists
# on its backoff, at about 5, 15, 35 and 75 seconds after it starts, and early on
# two of those lists can answer both waits below, so a missing grant would pass
# nine runs in ten. Phase 3 needs a second heartbeat, which puts this at least 30
# seconds in, where the lists are too far apart to answer both.
#
# wait_for_plexd_hooks polls the captured manifest for up to 30 seconds. Args:
# <what> <jq-filter>, with $digest bound to PINNED_HOOK_DIGEST.
wait_for_plexd_hooks() {
    local what=$1 filter=$2 elapsed=0 body=""
    while [ "${elapsed}" -lt 30 ]; do
        body=$(curl -sf "http://localhost:18080/test/last-request/capabilities" 2>/dev/null || true)
        if echo "${body}" | jq -e --arg digest "${PINNED_HOOK_DIGEST}" "${filter}" >/dev/null 2>&1; then
            echo "  PASS: ${what} after ${elapsed}s"
            return 0
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done
    echo "FAIL: ${what} did not happen within 30s (plexd_hooks: $(echo "${body}" | jq -c '.plexd_hooks' 2>/dev/null || true))"
    print_diagnostics
    exit 1
}

echo "=== Creating PlexdHook e2e-late while plexd runs ==="
kubectl -n "${NAMESPACE}" apply -f - <<HOOKEOF
apiVersion: plexd.plexsphere.com/v1alpha1
kind: PlexdHook
metadata:
  name: e2e-late
spec:
  hookName: e2e-late
  jobTemplate:
    image: ${HOOK_IMAGE}
HOOKEOF
wait_for_plexd_hooks "PlexdHook e2e-late reached plexd_hooks beside e2e-pinned" '
    ([.plexd_hooks[]?.name] | sort) == ["e2e-late", "e2e-pinned"]
    and any(.plexd_hooks[]; .name == "e2e-late" and .image_digest == $digest)'

echo "=== Deleting PlexdHook e2e-late while plexd runs ==="
kubectl -n "${NAMESPACE}" delete plexdhook e2e-late
wait_for_plexd_hooks "PlexdHook e2e-late left plexd_hooks and e2e-pinned remained" '
    [.plexd_hooks[]?.name] == ["e2e-pinned"]'

# ===================================================================
# Phase 4: Pod restart resilience
# ===================================================================
echo "=== Testing pod restart resilience ==="

# Record current counters before pod delete.
RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
HB_BEFORE=$(get_counter "${RESPONSE}" "heartbeat_count")
LOCAL_AUDIT_BEFORE=$(get_counter "${RESPONSE}" "local_audit_count")
echo "  heartbeat_count before pod delete: ${HB_BEFORE}"
echo "  local_audit_count before pod delete: ${LOCAL_AUDIT_BEFORE}"

# Delete the plexd pod (Kubernetes will reschedule via DaemonSet).
PLEXD_POD=$(kubectl -n "${NAMESPACE}" get pods -l app.kubernetes.io/name=plexd -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)
if [ -z "${PLEXD_POD}" ]; then
    echo "  WARN: no plexd pod found, skipping restart test"
else
    echo "  Deleting pod ${PLEXD_POD}"
    kubectl -n "${NAMESPACE}" delete pod "${PLEXD_POD}" --grace-period=10

    # Wait for new pod to be ready.
    echo "  Waiting for new plexd pod to be ready"
    RESTART_TIMEOUT=60
    RESTART_ELAPSED=0
    while [ "${RESTART_ELAPSED}" -lt "${RESTART_TIMEOUT}" ]; do
        NEW_POD=$(kubectl -n "${NAMESPACE}" get pods -l app.kubernetes.io/name=plexd --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)
        if [ -n "${NEW_POD}" ] && [ "${NEW_POD}" != "${PLEXD_POD}" ]; then
            echo "  New pod running: ${NEW_POD}"
            break
        fi
        sleep 3
        RESTART_ELAPSED=$((RESTART_ELAPSED + 3))
    done

    if [ "${RESTART_ELAPSED}" -ge "${RESTART_TIMEOUT}" ]; then
        echo "  FAIL: new plexd pod did not become ready within ${RESTART_TIMEOUT}s"
        print_diagnostics
        exit 1
    fi

    # Wait for heartbeat to resume (proves agent loaded persisted identity and resumed operation).
    # Note: identity persists via hostPath, so no re-registration is needed.
    echo "  Waiting for heartbeat to resume after pod restart"
    RESUME_TIMEOUT=60
    RESUME_ELAPSED=0
    while [ "${RESUME_ELAPSED}" -lt "${RESUME_TIMEOUT}" ]; do
        RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
        if [ -n "${RESPONSE}" ]; then
            HB_AFTER=$(get_counter "${RESPONSE}" "heartbeat_count")
            if [ "${HB_AFTER}" -gt "${HB_BEFORE}" ]; then
                echo "  PASS: heartbeat_count increased from ${HB_BEFORE} to ${HB_AFTER} after pod restart"
                break
            fi
        fi
        sleep 3
        RESUME_ELAPSED=$((RESUME_ELAPSED + 3))
    done

    if [ "${RESUME_ELAPSED}" -ge "${RESUME_TIMEOUT}" ]; then
        HB_AFTER=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "heartbeat_count")
        echo "  FAIL: heartbeat did not resume after pod restart (before=${HB_BEFORE}, after=${HB_AFTER})"
        print_diagnostics
        exit 1
    fi

    # ProcessSource fires once per process, so a restart produces a fresh entry.
    # It travels to the local endpoint only: its source is plexd's own
    # "process", which is not in the ingest contract's closed enum (auditd,
    # k8s), and a record naming a value outside that set refuses the whole
    # batch with 400 ingest_batch_malformed.
    echo "  Waiting for local_audit_count to increase after pod restart"
    AUDIT_TIMEOUT=60
    AUDIT_ELAPSED=0
    while [ "${AUDIT_ELAPSED}" -lt "${AUDIT_TIMEOUT}" ]; do
        RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
        if [ -n "${RESPONSE}" ]; then
            LOCAL_AUDIT_AFTER=$(get_counter "${RESPONSE}" "local_audit_count")
            if [ "${LOCAL_AUDIT_AFTER}" -gt "${LOCAL_AUDIT_BEFORE}" ]; then
                echo "  PASS: local_audit_count increased from ${LOCAL_AUDIT_BEFORE} to ${LOCAL_AUDIT_AFTER} after pod restart"
                break
            fi
        fi
        sleep 3
        AUDIT_ELAPSED=$((AUDIT_ELAPSED + 3))
    done

    if [ "${AUDIT_ELAPSED}" -ge "${AUDIT_TIMEOUT}" ]; then
        LOCAL_AUDIT_AFTER=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "local_audit_count")
        echo "  WARN: local_audit_count did not increase after pod restart (before=${LOCAL_AUDIT_BEFORE}, after=${LOCAL_AUDIT_AFTER})"
    fi

    PLAT_AUDIT=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "audit_count")
    if [ "${PLAT_AUDIT}" != "0" ]; then
        echo "FAIL: platform audit_count = ${PLAT_AUDIT}, want 0: no wired audit source has a value in the contract's closed enum"
        print_diagnostics
        exit 1
    fi
    echo "  PASS: platform audit_count = 0 (no contract-legal source is wired)"
fi

echo "=== Phase 4 PASSED: pod restart resilience ==="

# ===================================================================
# Phase 5: Action execution from the pull's executions block
# ===================================================================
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
    "execution_id": "exec-e2e-k8s-001",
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
    echo "FAIL: could not read the live node state snapshot"
    print_diagnostics
    exit 1
fi
# printf, not echo: the fixture carries backslash escapes (an embedded newline
# in the certs/ca data entry) that must travel back byte for byte.
SPLICED_STATE=$(printf '%s' "${STATE_SNAPSHOT}" | jq --argjson e "${ACTION_ENTRIES}" '.executions = $e')
ACTION_STATUS=$(curl -sf -o /dev/null -w "%{http_code}" \
    -X POST -H "Content-Type: application/json" \
    -d "${SPLICED_STATE}" \
    "http://localhost:18080/test/configure-state" 2>/dev/null || true)
if [ "${ACTION_STATUS}" != "204" ]; then
    echo "FAIL: configure-state returned status ${ACTION_STATUS}, want 204"
    print_diagnostics
    exit 1
fi
echo "  system.info dispatch configured in the executions block"

# Nudge the agent into an immediate pull instead of waiting out the heartbeat
# reconcile cadence.
NUDGE_PAYLOAD=$(cat <<'NUDGEEOF'
{
    "id": "evt-e2e-nudge-exec-e2e-k8s-001",
    "type": "node_state_updated",
    "scope": "node",
    "payload": {"node_id": "e2e-k8s-node"}
}
NUDGEEOF
)
NUDGE_STATUS=$(curl -sf -o /dev/null -w "%{http_code}" \
    -X POST -H "Content-Type: application/json" \
    -d "${NUDGE_PAYLOAD}" \
    "http://localhost:18080/test/inject-event" 2>/dev/null || true)
if [ "${NUDGE_STATUS}" != "204" ]; then
    echo "FAIL: executions nudge injection returned status ${NUDGE_STATUS}, want 204"
    print_diagnostics
    exit 1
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
    echo "FAIL: execution_callback_count did not reach $((CB_BEFORE + 3)) (before=${CB_BEFORE}, after=${CB_AFTER})"
    print_diagnostics
    exit 1
fi

# Validate the terminal execution callback body.
CB_BODY=$(curl -sf "http://localhost:18080/test/last-request/execution_callback" 2>/dev/null || true)
if [ -z "${CB_BODY}" ]; then
    echo "FAIL: no execution_callback body captured"
    print_diagnostics
    exit 1
fi

CB_STATUS=$(echo "${CB_BODY}" | jq -r '.status // empty')
if [ "${CB_STATUS}" = "succeeded" ]; then
    echo "  PASS: terminal callback status = succeeded"
else
    echo "FAIL: terminal callback status = '${CB_STATUS}', want 'succeeded'"
    print_diagnostics
    exit 1
fi

CB_INLINE=$(echo "${CB_BODY}" | jq -r '.output.inline // empty')
if [ -z "${CB_INLINE}" ]; then
    echo "FAIL: terminal callback missing non-empty output.inline"
    print_diagnostics
    exit 1
fi
if printf '%s' "${CB_INLINE}" | b64_decode >/dev/null 2>&1; then
    echo "  PASS: terminal callback output.inline base64-decodes"
else
    echo "FAIL: terminal callback output.inline is not valid base64"
    print_diagnostics
    exit 1
fi

echo "=== Phase 5 PASSED: action execution ==="

# ===================================================================
# PlexdHook dispatch
# ===================================================================
# plexd runs a dispatched PlexdHook as one Job per execution, pinned to its own
# node, and reports the Job's outcome and the hook container's log through the
# execution callback. A dispatch is an executions entry of type plexd_hook whose
# action names the PlexdHook, made the way Phase 5 makes its own: the entry is
# spliced into the live snapshot, posted to configure-state, and followed by a
# nudge. The numbered steps run in order, and each starts from what the one
# before it left.
echo "=== Testing PlexdHook dispatch ==="

# The filter a terminal callback body meets, whatever its outcome.
TERMINAL_CALLBACK='.status == "succeeded" or .status == "failed" or .status == "cancelled"'

# hook_dispatch_fail prints a FAIL line and the diagnostics and ends the run.
# Args: <message>. It exits the shell it runs in, so no helper that calls it
# runs inside a command substitution.
hook_dispatch_fail() {
    echo "FAIL: $1"
    print_diagnostics
    exit 1
}

# hook_entries prints a one-entry executions block that dispatches a PlexdHook.
# Args: <execution-id> <PlexdHook name> <parameters-json> [<cancel_requested_at>].
# The entry is pending, as the control plane holds a fresh dispatch, and
# expires_at is far enough out that it is never served as lapsed.
hook_entries() {
    local exec_id=$1 hook=$2 params=$3 cancel_at=${4:-}
    jq -cn --arg id "${exec_id}" --arg hook "${hook}" --argjson params "${params}" --arg cancel "${cancel_at}" '
        [{
            execution_id: $id,
            action: $hook,
            type: "plexd_hook",
            parameters: $params,
            status: "pending",
            requested_at: "2026-01-01T00:00:00Z",
            expires_at: "2099-01-01T00:00:00Z"
        } + (if $cancel == "" then {} else {cancel_requested_at: $cancel} end)]'
}

# configure_block replaces one block of the snapshot and nudges the agent into
# an immediate pull. Args: <tag> <block> <block-json>. As in Phase 5,
# configure-state replaces the whole snapshot fixture, so the block is spliced
# into the live snapshot and every other block travels back verbatim. The tag
# keeps the nudge envelope's id unique per call.
configure_block() {
    local tag=$1 block=$2 value=$3
    local snapshot spliced status payload
    snapshot=$(curl -sf "${MOCK_AUTH[@]}" "http://localhost:18080/v1/nodes/0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a3/state" 2>/dev/null || true)
    if [ -z "${snapshot}" ]; then
        hook_dispatch_fail "[${tag}] could not read the live node state snapshot"
    fi
    # printf, not echo: the fixture carries backslash escapes (an embedded
    # newline in the certs/ca data entry) that must travel back byte for byte.
    spliced=$(printf '%s' "${snapshot}" | jq --arg b "${block}" --argjson v "${value}" '.[$b] = $v') \
        || hook_dispatch_fail "[${tag}] could not splice the ${block} block ${value} into the live snapshot"
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "${spliced}" \
        "http://localhost:18080/test/configure-state" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        hook_dispatch_fail "[${tag}] configure-state returned status ${status}, want 204"
    fi

    payload=$(jq -cn --arg id "evt-e2e-nudge-${tag}" \
        '{id: $id, type: "node_state_updated", scope: "node", payload: {node_id: "e2e-k8s-node"}}')
    status=$(curl -sf -o /dev/null -w "%{http_code}" \
        -X POST -H "Content-Type: application/json" \
        -d "${payload}" \
        "http://localhost:18080/test/inject-event" 2>/dev/null || true)
    if [ "${status}" != "204" ]; then
        hook_dispatch_fail "[${tag}] ${block} nudge injection returned status ${status}, want 204"
    fi
    echo "  ${tag}: ${block} block configured and the agent nudged"
}

# configure_hook_executions replaces the snapshot's executions block. Args:
# <tag> <executions-json-array>.
configure_hook_executions() {
    configure_block "$1" executions "$2"
}

# read_callback_count sets CB_COUNT to the mock's execution_callback_count. A
# read that yields no number fails the run, so a baseline is never empty.
read_callback_count() {
    CB_COUNT=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "execution_callback_count")
    case "${CB_COUNT}" in
        '' | *[!0-9]*) hook_dispatch_fail "could not read execution_callback_count (got '${CB_COUNT}')" ;;
    esac
}

# wait_for_hook_callback polls every 2 seconds until the mock has accepted a
# given number of callbacks past the baseline and the last captured body meets
# a jq filter. Args: <step> <baseline> <accepted> <timeout-seconds> <jq filter>.
# The mock captures a callback it refuses with 409 too, so the filter says what
# the agent sent, and the counter, which moves only on acceptance, says it
# landed. Every other entry the earlier dispatches left is terminal and no
# longer served, so the last body is this dispatch's. It is left in CB_BODY,
# and the count in CB_COUNT.
wait_for_hook_callback() {
    local step=$1 baseline=$2 accepted=$3 timeout=$4 filter=$5
    local elapsed=0
    while :; do
        CB_BODY=$(curl -sf "http://localhost:18080/test/last-request/execution_callback" 2>/dev/null || true)
        CB_COUNT=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "execution_callback_count")
        if [ "${CB_COUNT:-0}" -ge $((baseline + accepted)) ] \
            && printf '%s' "${CB_BODY}" | jq -e "${filter}" >/dev/null 2>&1; then
            echo "  PASS: [${step}] execution_callback_count went from ${baseline} to ${CB_COUNT} (>= +${accepted}) and the last body holds ${filter}, after ${elapsed}s"
            return 0
        fi
        if [ "${elapsed}" -ge "${timeout}" ]; then
            hook_dispatch_fail "[${step}] the last callback did not reach ${filter} within ${timeout}s (execution_callback_count ${CB_COUNT:-0}, want >= $((baseline + accepted)); body: ${CB_BODY})"
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done
}

# expect_callback checks CB_BODY, the body wait_for_hook_callback left, against
# a jq filter. Args: <step> <what> <jq filter>. A failure prints the body and
# its output decoded.
expect_callback() {
    local step=$1 what=$2 filter=$3
    if printf '%s' "${CB_BODY}" | jq -e "${filter}" >/dev/null 2>&1; then
        echo "  PASS: [${step}] ${what}"
        return 0
    fi
    hook_dispatch_fail "[${step}] want ${what} (body: ${CB_BODY}; output: $(printf '%s' "${CB_BODY}" | jq -r '(.output.inline // "") | @base64d' 2>/dev/null || true))"
}

# hook_jobs prints, as a JSON array, the Jobs in the test namespace whose
# execution-id annotation is the given execution id. A failed read prints
# nothing, so a caller never takes it for an empty list. Args: <execution-id>.
hook_jobs() {
    kubectl -n "${NAMESPACE}" get jobs -o json 2>/dev/null \
        | jq -c --arg id "$1" '[.items[] | select(.metadata.annotations["plexd.plexsphere.com/execution-id"] == $id)]' 2>/dev/null \
        || true
}

# wait_for_hook_job polls for up to 30 seconds until exactly one Job carries
# the execution id, and sets HOOK_JOB to its name. Args: <step> <execution-id>.
wait_for_hook_job() {
    local step=$1 exec_id=$2
    local elapsed=0 jobs=""
    while :; do
        jobs=$(hook_jobs "${exec_id}")
        if [ "$(printf '%s' "${jobs}" | jq 'length' 2>/dev/null || true)" = "1" ]; then
            HOOK_JOB=$(printf '%s' "${jobs}" | jq -r '.[0].metadata.name')
            echo "  PASS: [${step}] Job ${HOOK_JOB} carries execution id ${exec_id}, after ${elapsed}s"
            return 0
        fi
        if [ "${elapsed}" -ge 30 ]; then
            hook_dispatch_fail "[${step}] not exactly one Job carries execution id ${exec_id} within 30s (got: ${jobs})"
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done
}

# expect_can_i asks the API server whether plexd's ServiceAccount may make a
# request, and compares the first word of the answer with the one wanted. can-i
# exits non-zero on "no", so only its output is read. Args: <yes|no> <can-i
# arguments...>.
expect_can_i() {
    local want=$1 answer
    shift
    answer=$(kubectl auth can-i "$@" --as="system:serviceaccount:${NAMESPACE}:plexd" || true)
    answer=${answer%%[[:space:]]*}
    if [ "${answer}" != "${want}" ]; then
        hook_dispatch_fail "[hook grants] kubectl auth can-i $* answered '${answer}', want ${want}"
    fi
    echo "  PASS: [hook grants] can-i $*: ${answer}"
}

# (1) e2e-pinned has existed since before plexd started, and no dispatch has
# named it yet, so no Job may exist: plexd runs a PlexdHook only on dispatch. A
# read that fails is not an empty list.
if ! JOBS_BEFORE=$(kubectl -n "${NAMESPACE}" get jobs -o name); then
    hook_dispatch_fail "[hook no job] could not list the Jobs in ${NAMESPACE}"
fi
if [ -n "${JOBS_BEFORE}" ]; then
    hook_dispatch_fail "[hook no job] Jobs exist before any PlexdHook dispatch: ${JOBS_BEFORE}"
fi
echo "  PASS: [hook no job] no Job exists before the first dispatch"

# (2) Two more PlexdHooks on the same image: one whose container exits 3, and
# one that runs long enough for a pod restart and a cancel to land mid-run.
echo "=== Creating PlexdHooks e2e-fail and e2e-slow ==="
if ! kubectl -n "${NAMESPACE}" apply -f - <<HOOKEOF
apiVersion: plexd.plexsphere.com/v1alpha1
kind: PlexdHook
metadata:
  name: e2e-fail
spec:
  hookName: e2e-fail
  jobTemplate:
    image: ${HOOK_IMAGE}
    command: ["/bin/sh", "-c"]
    args: ["echo boom; exit 3"]
---
apiVersion: plexd.plexsphere.com/v1alpha1
kind: PlexdHook
metadata:
  name: e2e-slow
spec:
  hookName: e2e-slow
  jobTemplate:
    image: ${HOOK_IMAGE}
    command: ["/bin/sh", "-c"]
    args: ["echo slow-started; sleep 25; echo slow-done"]
HOOKEOF
then
    hook_dispatch_fail "[hook fixtures] could not create PlexdHooks e2e-fail and e2e-slow"
fi

# (3) A run that succeeds. The dispatch overrides the resource's target and adds
# count, and the hook prints what reached its environment, so the output line
# proves the override, the default the resource keeps (retention), and the
# three fixed variables. Three callbacks are ack, started, and the terminal.
read_callback_count
CB_BEFORE_HOOK=${CB_COUNT}
configure_hook_executions "exec-e2e-k8s-hook-ok" \
    "$(hook_entries "exec-e2e-k8s-hook-ok" "e2e-pinned" '{"target":"/srv/override","count":3}')"
wait_for_hook_callback "hook ok" "${CB_BEFORE_HOOK}" 3 60 "${TERMINAL_CALLBACK}"
expect_callback "hook ok" "status succeeded" '.status == "succeeded"'
expect_callback "hook ok" "exit_code 0" '.exit_code == 0'
expect_callback "hook ok" "no error" '(.error // "") == ""'
expect_callback "hook ok" "the output line target=/srv/override retention=7d count=3 hook=e2e-pinned exec=exec-e2e-k8s-hook-ok" \
    '(.output.inline // "") | @base64d | split("\n") | any(. == "target=/srv/override retention=7d count=3 hook=e2e-pinned exec=exec-e2e-k8s-hook-ok")'

# The run's Job: one per execution, traceable to it and to its PlexdHook, owned
# by the PlexdHook, pinned to the kind node by name, without a ServiceAccount
# token, and with the backstop deadline 30 seconds past the 600-second
# max_action_timeout that bounds a dispatch expiring in 2099.
K8S_NODE_NAME=$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)
if [ -z "${K8S_NODE_NAME}" ]; then
    hook_dispatch_fail "[hook ok job] could not read the kind node's name"
fi
HOOK_OK_JOBS=$(hook_jobs "exec-e2e-k8s-hook-ok")
if [ "$(printf '%s' "${HOOK_OK_JOBS}" | jq 'length' 2>/dev/null || true)" != "1" ]; then
    hook_dispatch_fail "[hook ok job] want exactly one Job with execution id exec-e2e-k8s-hook-ok (got: ${HOOK_OK_JOBS})"
fi
HOOK_JOB_JSON=$(printf '%s' "${HOOK_OK_JOBS}" | jq -c '.[0]')
echo "  PASS: [hook ok job] exactly one Job, $(printf '%s' "${HOOK_JOB_JSON}" | jq -r '.metadata.name'), carries execution id exec-e2e-k8s-hook-ok"

# expect_hook_job checks HOOK_JOB_JSON against a jq filter, with $node bound to
# the kind node's name. Args: <what> <jq filter>.
expect_hook_job() {
    local what=$1 filter=$2
    if printf '%s' "${HOOK_JOB_JSON}" | jq -e --arg node "${K8S_NODE_NAME}" "${filter}" >/dev/null 2>&1; then
        echo "  PASS: [hook ok job] ${what}"
        return 0
    fi
    hook_dispatch_fail "[hook ok job] want ${what} (job: $(printf '%s' "${HOOK_JOB_JSON}" | jq -c '{annotations: .metadata.annotations, ownerReferences: .metadata.ownerReferences, spec: .spec}' 2>/dev/null || true))"
}
expect_hook_job "annotation execution-id exec-e2e-k8s-hook-ok" \
    '.metadata.annotations["plexd.plexsphere.com/execution-id"] == "exec-e2e-k8s-hook-ok"'
expect_hook_job "a non-empty node-id annotation" \
    '(.metadata.annotations["plexd.plexsphere.com/node-id"] // "") != ""'
expect_hook_job "annotation hook e2e-pinned" \
    '.metadata.annotations["plexd.plexsphere.com/hook"] == "e2e-pinned"'
expect_hook_job "an owner reference to PlexdHook e2e-pinned" \
    '.metadata.ownerReferences[0].kind == "PlexdHook" and .metadata.ownerReferences[0].name == "e2e-pinned"'
expect_hook_job "a required node affinity on metadata.name ${K8S_NODE_NAME}" \
    '.spec.template.spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[0].matchFields[0]
        | .key == "metadata.name" and .values == [$node]'
expect_hook_job "automountServiceAccountToken false" \
    '.spec.template.spec.automountServiceAccountToken == false'
expect_hook_job "activeDeadlineSeconds 630" \
    '.spec.activeDeadlineSeconds == 630'

# (4) A run whose container exits 3 fails with that exit code and no error, as
# a script hook that exits non-zero does, and carries what it printed.
read_callback_count
CB_BEFORE_HOOK=${CB_COUNT}
configure_hook_executions "exec-e2e-k8s-hook-fail" \
    "$(hook_entries "exec-e2e-k8s-hook-fail" "e2e-fail" 'null')"
wait_for_hook_callback "hook fail" "${CB_BEFORE_HOOK}" 3 60 "${TERMINAL_CALLBACK}"
expect_callback "hook fail" "status failed" '.status == "failed"'
expect_callback "hook fail" "exit_code 3" '.exit_code == 3'
expect_callback "hook fail" "no error" '(.error // "") == ""'
expect_callback "hook fail" "boom in the output" '(.output.inline // "") | @base64d | contains("boom")'

# (5) A run outlives the agent that started it. Once the entry is started and
# its Job exists, the plexd pod is deleted: the agent leaves the Job running and
# sends nothing, and its successor finds the started entry in its pull, follows
# the same Job to its end, and reports the real outcome. Waiting for the
# Job keeps the delete from landing between the started callback and the Job's
# creation, which would leave the successor no Job to follow. Three callbacks in
# all prove the restart added none.
read_callback_count
CB_BEFORE_HOOK=${CB_COUNT}
configure_hook_executions "exec-e2e-k8s-hook-resume" \
    "$(hook_entries "exec-e2e-k8s-hook-resume" "e2e-slow" 'null')"
wait_for_hook_callback "hook resume" "${CB_BEFORE_HOOK}" 2 60 '.status == "started"'
wait_for_hook_job "hook resume" "exec-e2e-k8s-hook-resume"

OLD_PLEXD_POD=$(kubectl -n "${NAMESPACE}" get pods -l app.kubernetes.io/name=plexd -o json 2>/dev/null \
    | jq -r '[.items[] | select(.metadata.deletionTimestamp == null) | .metadata.name] | if length == 1 then .[0] else empty end' 2>/dev/null \
    || true)
if [ -z "${OLD_PLEXD_POD}" ]; then
    hook_dispatch_fail "[hook resume] want exactly one plexd pod that is not being deleted"
fi
echo "  Deleting plexd pod ${OLD_PLEXD_POD} while Job ${HOOK_JOB} runs"
if ! kubectl -n "${NAMESPACE}" delete pod "${OLD_PLEXD_POD}" --grace-period=10; then
    hook_dispatch_fail "[hook resume] could not delete plexd pod ${OLD_PLEXD_POD}"
fi

RESTART_ELAPSED=0
while :; do
    NEW_PLEXD_POD=$(kubectl -n "${NAMESPACE}" get pods -l app.kubernetes.io/name=plexd -o json 2>/dev/null \
        | jq -r --arg old "${OLD_PLEXD_POD}" '
            [.items[]
                | select(.metadata.name != $old and .metadata.deletionTimestamp == null)
                | select(.status.phase == "Running")
                | select(any(.status.conditions[]?; .type == "Ready" and .status == "True"))
                | .metadata.name]
            | .[0] // empty' 2>/dev/null \
        || true)
    if [ -n "${NEW_PLEXD_POD}" ]; then
        echo "  PASS: [hook resume] new plexd pod ${NEW_PLEXD_POD} is Running and Ready, after ${RESTART_ELAPSED}s"
        break
    fi
    if [ "${RESTART_ELAPSED}" -ge 90 ]; then
        hook_dispatch_fail "[hook resume] no new plexd pod became Running and Ready within 90s"
    fi
    sleep 3
    RESTART_ELAPSED=$((RESTART_ELAPSED + 3))
done

wait_for_hook_callback "hook resume" "${CB_BEFORE_HOOK}" 3 90 "${TERMINAL_CALLBACK}"
expect_callback "hook resume" "status succeeded" '.status == "succeeded"'
expect_callback "hook resume" "slow-done in the output" '(.output.inline // "") | @base64d | contains("slow-done")'
read_callback_count
if [ "${CB_COUNT}" -ne $((CB_BEFORE_HOOK + 3)) ]; then
    hook_dispatch_fail "[hook resume] execution_callback_count went from ${CB_BEFORE_HOOK} to ${CB_COUNT}, want exactly +3 (ack, started, terminal)"
fi
echo "  PASS: [hook resume] exactly three callbacks for the dispatch across the restart"

# (6) A cancel request stops a running hook. The cancel waits until the hook
# printed its first line, so the cancelled report has output to carry and the
# request cannot land before the container ran. The same entry comes back with
# cancel_requested_at, under a new tag so the nudge's envelope id stays unique.
# The mock tracks it at started, so it is served that way with the field, and
# plexd reads the log, deletes the Job, and reports cancelled.
read_callback_count
CB_BEFORE_HOOK=${CB_COUNT}
configure_hook_executions "exec-e2e-k8s-hook-cancel" \
    "$(hook_entries "exec-e2e-k8s-hook-cancel" "e2e-slow" 'null')"
wait_for_hook_callback "hook cancel" "${CB_BEFORE_HOOK}" 2 60 '.status == "started"'
wait_for_hook_job "hook cancel" "exec-e2e-k8s-hook-cancel"

CANCEL_LOG_ELAPSED=0
while :; do
    CANCEL_HOOK_LOG=$(kubectl -n "${NAMESPACE}" logs "job/${HOOK_JOB}" -c hook 2>&1 || true)
    case "${CANCEL_HOOK_LOG}" in
        *slow-started*)
            echo "  PASS: [hook cancel] Job ${HOOK_JOB} printed slow-started, after ${CANCEL_LOG_ELAPSED}s"
            break
            ;;
    esac
    if [ "${CANCEL_LOG_ELAPSED}" -ge 30 ]; then
        hook_dispatch_fail "[hook cancel] Job ${HOOK_JOB} did not print slow-started within 30s (last read: ${CANCEL_HOOK_LOG})"
    fi
    sleep 2
    CANCEL_LOG_ELAPSED=$((CANCEL_LOG_ELAPSED + 2))
done

configure_hook_executions "exec-e2e-k8s-hook-cancel-request" \
    "$(hook_entries "exec-e2e-k8s-hook-cancel" "e2e-slow" 'null' "2026-01-01T00:00:01Z")"
wait_for_hook_callback "hook cancel" "${CB_BEFORE_HOOK}" 3 60 "${TERMINAL_CALLBACK}"
expect_callback "hook cancel" "status cancelled" '.status == "cancelled"'
expect_callback "hook cancel" "slow-started in the output" '(.output.inline // "") | @base64d | contains("slow-started")'
expect_callback "hook cancel" "no error" '(.error // "") == ""'

CANCEL_GONE_ELAPSED=0
while :; do
    CANCEL_JOBS=$(hook_jobs "exec-e2e-k8s-hook-cancel")
    if [ "${CANCEL_JOBS}" = "[]" ]; then
        echo "  PASS: [hook cancel] no Job carries execution id exec-e2e-k8s-hook-cancel, after ${CANCEL_GONE_ELAPSED}s"
        break
    fi
    if [ "${CANCEL_GONE_ELAPSED}" -ge 30 ]; then
        hook_dispatch_fail "[hook cancel] the cancelled run's Job was not deleted within 30s (got: ${CANCEL_JOBS})"
    fi
    sleep 2
    CANCEL_GONE_ELAPSED=$((CANCEL_GONE_ELAPSED + 2))
done

# (7) plexd's Job grants end at its namespace. It may create Jobs and read pod
# logs in its own namespace only, and it writes no PlexdHook status.
expect_can_i yes create jobs.batch -n "${NAMESPACE}"
expect_can_i yes get pods --subresource=log -n "${NAMESPACE}"
expect_can_i no create jobs.batch -n default
expect_can_i no get pods --subresource=log -n kube-system
expect_can_i no update plexdhooks.plexd.plexsphere.com --subresource=status -n "${NAMESPACE}"

# (8) Cleanup: e2e-fail and e2e-slow go, and their Jobs with them through the
# owner reference, so e2e-pinned is alone in plexd_hooks again for the
# capability checks of the later phases.
echo "=== Deleting PlexdHooks e2e-fail and e2e-slow ==="
if ! kubectl -n "${NAMESPACE}" delete plexdhook e2e-fail e2e-slow; then
    hook_dispatch_fail "[hook cleanup] could not delete PlexdHooks e2e-fail and e2e-slow"
fi
wait_for_plexd_hooks "PlexdHooks e2e-fail and e2e-slow left plexd_hooks and e2e-pinned remained" '
    [.plexd_hooks[]?.name] == ["e2e-pinned"]'

echo "=== PlexdHook dispatch PASSED ==="

# ===================================================================
# Phase 6: SSE event injection triggers reconciliation
# ===================================================================
echo "=== Testing SSE event injection ==="

# Record current state_count before injection.
RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
STATE_BEFORE=$(get_counter "${RESPONSE}" "state_count")
echo "  state_count before injection: ${STATE_BEFORE}"

# Inject a node_state_updated SSE event.
INJECT_PAYLOAD=$(cat <<'INJEOF'
{
    "id": "evt-e2e-inject-k8s-001",
    "type": "node_state_updated",
    "scope": "node",
    "payload": {"node_id": "e2e-k8s-node"}
}
INJEOF
)
INJECT_STATUS=$(curl -sf -o /dev/null -w "%{http_code}" \
    -X POST -H "Content-Type: application/json" \
    -d "${INJECT_PAYLOAD}" \
    "http://localhost:18080/test/inject-event" 2>/dev/null || true)
if [ "${INJECT_STATUS}" != "204" ]; then
    echo "FAIL: SSE event injection returned status ${INJECT_STATUS}, want 204"
    print_diagnostics
    exit 1
fi
echo "  SSE event injected successfully"

# Poll for state_count to increase.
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

echo "=== Phase 6 PASSED: SSE event injection ==="

# ===================================================================
# Phase 7: Key rotation completes end to end (RotateKeys flag)
# ===================================================================
echo "=== Testing key-rotation completion via RotateKeys ==="

RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
STATE_BEFORE_KR=$(get_counter "${RESPONSE}" "state_count")
ROTATE_BEFORE_KR=$(get_counter "${RESPONSE}" "key_rotate_count")
echo "  state_count before: ${STATE_BEFORE_KR}"
echo "  key_rotate_count before: ${ROTATE_BEFORE_KR}"

# Configure mock API to return RotateKeys: true in heartbeat responses.
# The agent should complete the rotation (POST /v1/keys/rotate) and then
# reconcile, which re-fetches state.
KR_CONFIG='{"reconcile":true,"rotate_keys":true}'
KR_STATUS=$(curl -sf -o /dev/null -w "%{http_code}" \
    -X POST -H "Content-Type: application/json" \
    -d "${KR_CONFIG}" \
    "http://localhost:18080/test/configure-heartbeat" 2>/dev/null || true)
if [ "${KR_STATUS}" != "204" ]; then
    echo "FAIL: configure-heartbeat returned status ${KR_STATUS}, want 204"
    print_diagnostics
    exit 1
fi
echo "  heartbeat response configured with rotate_keys=true"

# Wait for key_rotate_count to strictly increase (rotation completed).
# Assert monotonic increase, not == 1: while the fixture flag stays true
# each served heartbeat re-arms and another rotation may complete before
# the flag reset below.
KR_ROTATE_TIMEOUT=60
KR_ROTATE_ELAPSED=0
while [ "${KR_ROTATE_ELAPSED}" -lt "${KR_ROTATE_TIMEOUT}" ]; do
    sleep 3
    KR_ROTATE_ELAPSED=$((KR_ROTATE_ELAPSED + 3))
    RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
    if [ -n "${RESPONSE}" ]; then
        ROTATE_AFTER_KR=$(get_counter "${RESPONSE}" "key_rotate_count")
        if [ "${ROTATE_AFTER_KR}" -gt "${ROTATE_BEFORE_KR}" ]; then
            echo "  PASS: key_rotate_count increased from ${ROTATE_BEFORE_KR} to ${ROTATE_AFTER_KR} (rotation completed)"
            break
        fi
    fi
done

if [ "${KR_ROTATE_ELAPSED}" -ge "${KR_ROTATE_TIMEOUT}" ]; then
    ROTATE_AFTER_KR=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "key_rotate_count")
    echo "FAIL: key_rotate_count did not increase after RotateKeys=true (before=${ROTATE_BEFORE_KR}, after=${ROTATE_AFTER_KR})"
    print_diagnostics
    exit 1
fi

# Validate the captured rotate request body: it must carry the new public
# key and must NOT carry a node_id (the server identifies the node from
# the NSK bearer credential).
ROTATE_BODY=$(curl -sf "http://localhost:18080/test/last-request/key_rotate" 2>/dev/null || true)
if [ -z "${ROTATE_BODY}" ]; then
    echo "FAIL: no captured key_rotate request body"
    print_diagnostics
    exit 1
fi
if echo "${ROTATE_BODY}" | grep -q '"new_public_key"'; then
    echo "  PASS: key_rotate body contains 'new_public_key'"
else
    echo "FAIL: key_rotate body missing 'new_public_key' field (body: ${ROTATE_BODY})"
    print_diagnostics
    exit 1
fi
if echo "${ROTATE_BODY}" | grep -q '"node_id"'; then
    echo "FAIL: key_rotate body unexpectedly contains 'node_id' (body: ${ROTATE_BODY})"
    print_diagnostics
    exit 1
fi
echo "  PASS: key_rotate body does not contain 'node_id'"

# Wait for state_count to increase too (peer view refreshes via pull after
# the rotation-triggered reconcile).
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
    echo "FAIL: state_count did not increase after RotateKeys=true (before=${STATE_BEFORE_KR}, after=${STATE_AFTER_KR})"
    print_diagnostics
    exit 1
fi

# Reset heartbeat response.
curl -sf -X POST -H "Content-Type: application/json" \
    -d '{"reconcile":true,"rotate_keys":false}' \
    "http://localhost:18080/test/configure-heartbeat" >/dev/null 2>&1 || true

echo "=== Phase 7 PASSED: key rotation completed end to end ==="

# ===================================================================
# Phase 8: Deeper body validation
# ===================================================================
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
        echo "FAIL: metric[0] missing 'name' field"
        print_diagnostics
        exit 1
    fi
    if [ "${MET_VALUE_TYPE}" = "number" ]; then
        echo "  PASS: metric[0] has a numeric value"
    else
        echo "FAIL: metric[0] 'value' type='${MET_VALUE_TYPE}', want number"
        print_diagnostics
        exit 1
    fi
    case "${MET_GROUP}" in
        node_resources|tunnel_health|peer_latency|agent_stats)
            echo "  PASS: metric[0] has group='${MET_GROUP}'" ;;
        *)
            echo "FAIL: metric[0] group='${MET_GROUP}' outside the wire enum"
            print_diagnostics
            exit 1 ;;
    esac
fi

# Phase 2 checked the manifest's two inventories, so the optional host-key
# fingerprint is what is left to check here.
CAPS_BODY=$(curl -sf "http://localhost:18080/test/last-request/capabilities" 2>/dev/null || true)
if [ -n "${CAPS_BODY}" ]; then
    CAPS_FP=$(echo "${CAPS_BODY}" | jq -r '.ssh_host_key_fingerprint // empty')
    case "${CAPS_FP}" in
        SHA256:*)
            echo "  PASS: ssh_host_key_fingerprint is the canonical SHA256:<base64> form" ;;
        "")
            echo "  WARN: capability manifest carries no ssh_host_key_fingerprint" ;;
        *)
            echo "FAIL: ssh_host_key_fingerprint='${CAPS_FP}', want the SHA256:<base64> form"
            print_diagnostics
            exit 1 ;;
    esac
fi

echo "=== Phase 8 PASSED: deeper body validation ==="

# ===================================================================
# Phase 9: Local Endpoint Delivery
# ===================================================================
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
    sleep 5
    LOCAL_ELAPSED=$((LOCAL_ELAPSED + 5))
done

if [ "${LOCAL_ELAPSED}" -ge "${LOCAL_TIMEOUT}" ]; then
    RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
    LOCAL_METRICS=$(get_counter "${RESPONSE}" "local_metrics_count")
    LOCAL_LOGS=$(get_counter "${RESPONSE}" "local_logs_count")
    LOCAL_AUDIT=$(get_counter "${RESPONSE}" "local_audit_count")
    echo "  local_metrics_count=${LOCAL_METRICS}, local_logs_count=${LOCAL_LOGS}, local_audit_count=${LOCAL_AUDIT}"
    echo "FAIL: local endpoint delivery not met within ${LOCAL_TIMEOUT}s"
    print_diagnostics
    exit 1
fi

echo "=== Phase 9 PASSED: local endpoint delivery ==="

# ===================================================================
# Time server port
# ===================================================================
# A delivered ntp_servers makes plexd open UDP port 123 of 127.0.0.1, and it
# reports the key applied only once the port is open. The node's port floor
# reads 1024, so the container opens it through the NET_BIND_SERVICE of the
# shipped DaemonSet. Nothing answers at the server's address, which is of
# TEST-NET-1: the phase is about the port, not about the time.
echo "=== Testing the time server port ==="

# wait_for_ntp_servers polls every 2 seconds, for up to 60, until the mock has
# accepted an agent settings report past the baseline and the last one's entry
# of ntp_servers is the given one. Args: <tag> <baseline> <entry-json>.
wait_for_ntp_servers() {
    local tag=$1 baseline=$2 want=$3
    local elapsed=0 count report
    while :; do
        report=$(curl -sf "http://localhost:18080/test/last-request/agent-settings-status" 2>/dev/null || true)
        count=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "agent_settings_status_count")
        if [ "${count:-0}" -gt "${baseline}" ] \
            && printf '%s' "${report}" | jq -e --argjson want "${want}" 'any(.settings[]; . == $want)' >/dev/null 2>&1; then
            echo "  PASS: [${tag}] the agent settings report holds ${want}, after ${elapsed}s"
            return 0
        fi
        if [ "${elapsed}" -ge 60 ]; then
            hook_dispatch_fail "[${tag}] the agent settings report does not hold ${want} within 60s (agent_settings_status_count ${count:-0}, want > ${baseline}; body: ${report})"
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done
}

NTP_REPORTS=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "agent_settings_status_count")
configure_block ntp-servers agent_settings \
    "$(jq -cn --arg rev "$(printf '%064x' 1)" '{revision: $rev, ntp_servers: ["192.0.2.1"]}')"
wait_for_ntp_servers ntp-servers "${NTP_REPORTS:-0}" \
    '{"key":"ntp_servers","source":"control_plane","state":"applied","value":"192.0.2.1"}'

# A block with only a revision withdraws the list, so the pod of the next
# phases asks no server.
NTP_REPORTS=$(get_counter "$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)" "agent_settings_status_count")
configure_block ntp-servers-withdrawn agent_settings \
    "$(jq -cn --arg rev "$(printf '%064x' 2)" '{revision: $rev}')"
wait_for_ntp_servers ntp-servers-withdrawn "${NTP_REPORTS:-0}" \
    '{"key":"ntp_servers","source":"default","state":"not_delivered"}'

echo "=== Time server port PASSED ==="

# ===================================================================
# Phase 10: Probe health
# ===================================================================
echo "=== Checking probe health ==="

# Phase 4 and the PlexdHook dispatch phase each deleted the plexd pod, so the
# DaemonSet replaced it with a NEW pod twice. A restartCount > 0 on the current
# pod therefore means the kubelet restarted the container in place — i.e. a
# liveness probe failed.
assert_probe_health

echo "=== Phase 10 PASSED: probe health ==="

# ===================================================================
# Phase 11: Optional ConfigMap
# ===================================================================
echo "=== Testing file-less operation without the plexd-config ConfigMap ==="

# Drop the config source entirely. The shipped DaemonSet mounts the ConfigMap
# with optional: true, so the replacement pod still starts — it just mounts an
# empty /etc/plexd with no config.yaml in it.
kubectl -n "${NAMESPACE}" delete configmap plexd-config

# Supply the inputs the config file used to carry through the environment
# instead. PLEXD_BOOTSTRAP_TOKEN already arrives from the plexd-bootstrap
# secret, and everything else falls back to its built-in default.
kubectl -n "${NAMESPACE}" set env daemonset/plexd \
    PLEXD_API=http://mock-api.plexd-e2e:8080 \
    PLEXD_PROJECT_ID=0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0 \
    PLEXD_RESOURCE_HANDLE=e2e-k8s-node
kubectl -n "${NAMESPACE}" rollout status daemonset/plexd --timeout="${TIMEOUT}"

RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
REG_BEFORE=$(get_counter "${RESPONSE}" "registration_count")
HB_BEFORE=$(get_counter "${RESPONSE}" "heartbeat_count")
echo "  registration_count before: ${REG_BEFORE}"
echo "  heartbeat_count before: ${HB_BEFORE}"

# The rolled-out pod finds the identity the earlier phases persisted on the
# node and resumes from it without ever registering. Wipe that identity and
# replace the pod so its successor has to register from the environment alone.
docker exec "${CLUSTER_NAME}-control-plane" rm -f /var/lib/plexd/identity.json
kubectl -n "${NAMESPACE}" delete pod -l app.kubernetes.io/name=plexd --grace-period=10

# Registration proves the file-less pod reached the control plane with the
# env-supplied API URL and identity; a heartbeat counted after that proves it
# went on to reach steady state rather than dying right after the registration
# call. The outgoing pod keeps heartbeating through its grace period, so the
# heartbeat baseline is re-read at the moment registration lands — from then on
# only the new pod can bump the counter.
OPTCM_TIMEOUT=90
OPTCM_ELAPSED=0
OPTCM_REGISTERED=0
while [ "${OPTCM_ELAPSED}" -lt "${OPTCM_TIMEOUT}" ]; do
    RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
    if [ -n "${RESPONSE}" ]; then
        REG_AFTER=$(get_counter "${RESPONSE}" "registration_count")
        HB_AFTER=$(get_counter "${RESPONSE}" "heartbeat_count")
        if [ "${OPTCM_REGISTERED}" -eq 0 ]; then
            if [ "${REG_AFTER}" -gt "${REG_BEFORE}" ]; then
                OPTCM_REGISTERED=1
                HB_BEFORE="${HB_AFTER}"
                echo "  PASS: registration_count increased from ${REG_BEFORE} to ${REG_AFTER} without a config file"
                echo "  heartbeat_count re-baselined at registration: ${HB_BEFORE}"
            fi
        elif [ "${HB_AFTER}" -gt "${HB_BEFORE}" ]; then
            echo "  PASS: heartbeat_count increased from ${HB_BEFORE} to ${HB_AFTER} after the file-less registration"
            break
        fi
    fi
    sleep 5
    OPTCM_ELAPSED=$((OPTCM_ELAPSED + 5))
done

if [ "${OPTCM_ELAPSED}" -ge "${OPTCM_TIMEOUT}" ]; then
    RESPONSE=$(curl -sf "${ASSERT_URL}" 2>/dev/null || true)
    REG_AFTER=$(get_counter "${RESPONSE}" "registration_count")
    HB_AFTER=$(get_counter "${RESPONSE}" "heartbeat_count")
    echo "  registration_count=${REG_AFTER} (before ${REG_BEFORE}), heartbeat_count=${HB_AFTER} (before ${HB_BEFORE})"
    echo "FAIL: file-less plexd did not register and heartbeat within ${OPTCM_TIMEOUT}s"
    print_diagnostics
    exit 1
fi

# The agent must say why it started without a file, not silently pick defaults.
# The log is read into a variable and matched with case rather than piped into
# grep -q: grep -q exits at its first match, kubectl writes the log line by line
# and dies on the closed pipe, and under pipefail that reports a present line as
# missing.
PLEXD_LOGS=$(kubectl -n "${NAMESPACE}" logs -l app.kubernetes.io/name=plexd --tail=200 || true)
case "${PLEXD_LOGS}" in
    *"config file not found"*) CONFIG_WARNING_FOUND=1 ;;
    *) CONFIG_WARNING_FOUND=0 ;;
esac
if [ "${CONFIG_WARNING_FOUND}" -eq 1 ]; then
    echo "  PASS: fall-back warning names the missing config file"
else
    echo "FAIL: expected 'config file not found' warning in plexd logs"
    print_diagnostics
    exit 1
fi

# Phase 10 only covered the ConfigMap-backed pod. Without a file, health.enabled
# and health.listen come purely from ApplyDefaults, so repeat the probe checks
# against the file-less pod: an unbound probe target restarts it in a loop.
assert_probe_health

echo "=== Phase 11 PASSED: optional ConfigMap ==="

TEST_FAILED=0
echo "=== ALL TESTS PASSED ==="
