---
title: Kubernetes E2E Test
package: test/e2e/kubernetes
feature: PXD-0039
---

# Kubernetes E2E Test

Validates that plexd deployed as a Kubernetes DaemonSet successfully registers, sends heartbeats, retrieves state, reports capabilities, converges to desired state, forwards metrics, logs, and audit events to the Central API, and opens UDP port 123 for the NTP servers a pull delivers. The test uses [kind](https://kind.sigs.k8s.io/) to create a local single-node cluster, applies all production manifests from `deploy/kubernetes/`, deploys a mock-api as a ClusterIP Service, and polls the assertion endpoint to verify plexd's lifecycle calls.

## Cluster Topology

![Inside the kind cluster plexd-e2e, the plexd DaemonSet, one pod per node on the host network, calls the mock-api Deployment, which listens on port 8080 for HTTP and on port 8443 for TLS behind the ClusterIP Service mock-api.plexd-e2e on ports 8080 and 8443. A port-forward on port 18080 lets the test script read localhost:18080/test/assertions.](../../diagrams/development-kubernetes-topology.svg)

| Component | Image | Source | Purpose |
|-----------|-------|--------|---------|
| `mock-api` | `mockapi:e2e` | `test/e2e/mockapi/Dockerfile` | Fixture-based mock Central API, tracks call counters |
| `plexd` | `plexd:e2e` | `deploy/docker/Dockerfile` | Agent under test, deployed as DaemonSet |
| PlexdHook Jobs | `plexd-hook:e2e` | `test/e2e/kubernetes/Dockerfile.hook` | Image the PlexdHook fixtures name; plexd runs it as a Job on the node when a dispatch names the hook |

## Test Phases

### 1. Pre-flight checks

Verifies that `kind`, `kubectl`, `docker`, `curl`, and `jq` are available on `$PATH`. Exits immediately if any tool is missing.

### 2. Cluster creation

Deletes any pre-existing cluster with the same name, then creates a new kind cluster with `--wait 60s` for node readiness.

Before it deploys the DaemonSet, the script writes `1024`, the kernel's default, to `/proc/sys/net/ipv4/ip_unprivileged_port_start` in the kind node, reads it back and fails unless it holds. The node is a container, and Docker sets that floor to `0` there. plexd runs in the node's network namespace, so at `0` it could open port 123 without `NET_BIND_SERVICE`, and the [time server port](#_12-time-server-port) phase would prove nothing about the shipped DaemonSet.

### 3. Image build and load

Builds the mock-api and plexd images from the repository root and the PlexdHook image from `test/e2e/kubernetes/Dockerfile.hook`, then loads all three into the kind cluster node with `kind load docker-image`. The mock-api and plexd pods use `imagePullPolicy: Never` to avoid registry pulls.

The PlexdHook image is `busybox:1.37.0-musl` plus one `LABEL`. It is built rather than pulled because `kind load docker-image` refuses a pulled multi-platform image on a docker host with the containerd image store, and accepts a locally built single-platform one. The `LABEL` makes the build produce an image of its own instead of the base image as pulled.

A PlexdHook must name its image by a `sha256` digest, and the node's containerd finds a loaded image by its tag only. The script therefore reads the digest the node holds for `docker.io/library/plexd-hook:e2e`, the third column of `ctr -n k8s.io images ls`, and fails unless it is `sha256:` followed by 64 hex characters. It then adds the digest alias with `ctr -n k8s.io images tag docker.io/library/plexd-hook:e2e docker.io/library/plexd-hook@<digest>`; without it the kubelet tries to pull the digest reference. The PlexdHook fixtures name the image as `docker.io/library/plexd-hook@<digest>`, and the capability checks compare `image_digest` with the same digest.

### 4. Manifest application

Manifests are applied in dependency order:

| Order | Resource | Source | Notes |
|-------|----------|--------|-------|
| 1 | Namespace `plexd-e2e` | `kubectl create namespace` | Test-specific namespace |
| 2 | PlexdNodeState CRD | `deploy/kubernetes/crds/plexdnodestate-crd.yaml` | Cluster-scoped |
| 3 | PlexdHook CRD | `deploy/kubernetes/crds/plexdhook-crd.yaml` | Cluster-scoped; the script waits for `Established` |
| 4 | PlexdHook fixtures | Inline heredoc | `e2e-pinned` (the loaded hook image by digest, two parameters, a script that prints what reaches its environment) and `e2e-tagged` (tag-pinned image) for the boot-time discovery; creating them runs nothing, and the [PlexdHook dispatch](#_10-plexdhook-dispatch) phase dispatches `e2e-pinned` |
| 5 | ServiceAccount | `deploy/kubernetes/serviceaccount.yaml` | Namespace patched via sed |
| 6 | RBAC | `deploy/kubernetes/rbac.yaml` | Namespace patched via the same sed, which moves the `plexd-hook-runner` Role and the subjects of both bindings into the test namespace |
| 7 | Bootstrap Secret | `kubectl create secret generic` | Token: `e2e-test-token` |
| 8 | ConfigMap | `kubectl create configmap` | Inline config pointing to mock-api |
| 9 | mock-api Deployment + Service | `test/e2e/kubernetes/mock-api-manifests.yaml` | ClusterIP on ports 8080 (HTTP) and 8443 (TLS) |
| 10 | plexd DaemonSet | `deploy/kubernetes/daemonset.yaml` | Image and namespace patched via sed |

The DaemonSet manifest is patched at apply time using `--dry-run=client -o yaml | sed` to substitute the namespace, image tag, and pull policy.

### 5. Readiness wait

- mock-api Deployment: `kubectl rollout status` with 60s timeout.
- plexd DaemonSet: `kubectl rollout status` with configurable timeout (default 120s).

### 6. Port-forward and initial assertions

Port-forward from `localhost:18080` to `svc/mock-api:8080` is started in the background. The script waits up to 30 seconds until `kubectl` reports the forward on `127.0.0.1:18080` and `GET /v1/health` answers through it. If `kubectl` exits before that, or the 30 seconds pass, the run fails with a `FAIL` line and `kubectl`'s output. The script then polls `GET /test/assertions` every 5 seconds for up to 60 seconds until all 8 counters are >= 1.

### 7. Request body validation

Uses `GET /test/last-request/{endpoint}` to verify the content of request payloads:

| Endpoint | Validated Fields |
|----------|-----------------|
| `register` | `bootstrap_token`, `project_id`, `resource_handle`, `nonce` (each non-empty) |
| `heartbeat` | Valid JSON with `client_now` (RFC 3339), `binary_checksum` (32-byte base64 digest), `binary_version` (non-empty) and `nat_summary` (a JSON object); `platform.os` is `linux`, `platform.arch` is the Docker host's architecture, the `Server.Arch` that `docker version` reports, `platform.kernel` is the host's `uname -r`, since the pod shares the kernel, `platform.distribution` is `Distroless`, the `PRETTY_NAME` of plexd's distroless image, and `control_plane_path` is `{"kind":"direct"}` |
| `capabilities` | `binary_version` and a 32-byte `binary_checksum`, no `binary` key, eleven `builtin_actions`, and exactly one `plexd_hooks` entry: `e2e-pinned` with its digest, `sandbox: true`, its two parameters, and no `timeout_seconds` |

### 8. Periodic loop verification

Waits up to 60 seconds for `heartbeat_count` and `metrics_count` to reach >= 2, proving that self-generating periodic loops run continuously. Logs and audit are tested via pod restart.

The phase then checks the live [PlexdHook inventory](../actions/plexdhook-crd.md#keeping-the-list-current). With plexd running and no pod restart, it creates the digest-pinned PlexdHook `e2e-late` and polls `GET /test/last-request/capabilities` for up to 30 seconds until `plexd_hooks` holds `e2e-late` beside `e2e-pinned`. It then deletes `e2e-late` and polls for up to 30 seconds until `e2e-pinned` is alone. The boot list cannot produce either result, so this covers what the fake API server in `internal/kubernetes` cannot: a real API server's watch stream and the `plexdhooks` `watch` grant in `deploy/kubernetes/rbac.yaml`.

The check runs after the second heartbeat on purpose. Without a working watch, plexd still lists on its backoff, at about 5, 15, 35 and 75 seconds after it starts. Earlier in the run two of those lists can answer both polls, so a missing grant would pass. From 30 seconds on they are too far apart to do that.

### 9. Pod restart resilience

Deletes the plexd pod and waits for the DaemonSet controller to schedule a new pod. Verifies:
- New pod becomes ready within 60 seconds
- Heartbeat resumes (agent loads persisted identity from hostPath and enters steady state)
- `audit_count` increases (new `ProcessSource` fires `process_start` in the new pod)

Note: `registration_count` does not increase because the identity persists via the `hostPath` volume at `/var/lib/plexd`. This is correct production behavior — the agent reuses its existing registration.

### 10. PlexdHook dispatch

Runs after the script's action execution phase and checks how plexd runs a [dispatched PlexdHook](../actions/plexdhook-crd.md): as one Job per execution in plexd's namespace, pinned to its node, with the Job's outcome and the hook container's log reported through the execution callback. Each dispatch is made the way the action execution phase makes its own. The script reads the live snapshot from the state endpoint, sets `.executions` to one `pending` entry of `type: plexd_hook` whose `action` names the PlexdHook, posts the snapshot to `/test/configure-state`, and injects a `node_state_updated` event so plexd pulls at once. It then polls `execution_callback_count` and reads the last body from `/test/last-request/execution_callback`. The steps run in order:

1. `kubectl get jobs` finds no Job in the namespace, although `e2e-pinned` has existed since before plexd started.
2. The script creates `e2e-fail` (`echo boom; exit 3`) and `e2e-slow` (`echo slow-started; sleep 25; echo slow-done`) on the hook image.
3. `exec-e2e-k8s-hook-ok` dispatches `e2e-pinned` with `{"target":"/srv/override","count":3}`. Within 60 seconds it ends `succeeded` with `exit_code` 0 and the output line `target=/srv/override retention=7d count=3 hook=e2e-pinned exec=exec-e2e-k8s-hook-ok`: the dispatch overrides the resource's `target`, and the resource's `retention` stays. Exactly one Job carries the execution id in its `plexd.plexsphere.com/execution-id` annotation. It has a non-empty `plexd.plexsphere.com/node-id` annotation, `plexd.plexsphere.com/hook: e2e-pinned`, an owner reference to the PlexdHook `e2e-pinned`, a required node affinity on `metadata.name` naming the kind node, `automountServiceAccountToken: false`, and `activeDeadlineSeconds: 630`, which is the default `max_action_timeout` of 600 seconds plus 30.
4. `exec-e2e-k8s-hook-fail` dispatches `e2e-fail` and ends `failed` with `exit_code` 3, no `error`, and `boom` in the output.
5. `exec-e2e-k8s-hook-resume` dispatches `e2e-slow`. Once the callback count shows `started` and the Job exists, the script deletes the plexd pod and waits up to 90 seconds for its successor to be Running and Ready. The old agent leaves the Job running, and the new one follows it to its end: within another 90 seconds the dispatch ends `succeeded` with `slow-done` in its output, after exactly three callbacks in all.
6. `exec-e2e-k8s-hook-cancel` dispatches `e2e-slow`. Once it is `started` and `kubectl logs job/<name> -c hook` shows `slow-started`, the script posts the same entry again with `cancel_requested_at`. The dispatch ends `cancelled` with `slow-started` in its output and no `error`, and within 30 seconds no Job carries its execution id.
7. `kubectl auth can-i --as=system:serviceaccount:plexd-e2e:plexd` answers yes to `create jobs.batch` and `get pods --subresource=log` in `plexd-e2e`, and no to `create jobs.batch -n default`, `get pods --subresource=log -n kube-system`, and `update plexdhooks.plexd.plexsphere.com --subresource=status`.
8. The script deletes `e2e-fail` and `e2e-slow` and waits up to 30 seconds until `plexd_hooks` lists `e2e-pinned` alone again, so the capability checks of the later phases hold.

Every failure prints a `FAIL` line and the diagnostics and ends the run.

### 11. Local endpoint delivery

Polls `GET /test/assertions` until `local_metrics_count`, `local_logs_count`, and `local_audit_count` are all >= 1 (timeout: 60s). Validates that the local endpoint credential chain works in Kubernetes: NSK from registration → secret fetch → AES-256-GCM decryption → Bearer token → HTTPS POST to `mock-api.plexd-e2e:8443`.

### 12. Time server port

Checks that plexd opens UDP port 123 of `127.0.0.1` with the capabilities of the shipped DaemonSet (see [The Port](../networking/time-server.md#the-port)). plexd reports `ntp_servers` as `applied` only once the port is open, so the phase needs no NTP server: the delivered one is `192.0.2.1`, an address of TEST-NET-1 where nothing answers.

The script sets one block of the live snapshot at a time, posts the snapshot to `/test/configure-state` and injects a `node_state_updated` event, as the PlexdHook dispatch phase does. Each check waits up to 60 seconds until the mock has accepted another agent settings report and `GET /test/last-request/agent-settings-status` holds the wanted entry:

1. An `agent_settings` block delivers `ntp_servers: ["192.0.2.1"]`. The entry must be `{"key":"ntp_servers","source":"control_plane","state":"applied","value":"192.0.2.1"}`.
2. A block with only a revision withdraws the list. The entry must be `{"key":"ntp_servers","source":"default","state":"not_delivered"}`, so the pod of the later phases asks no server. The mock goes on serving this block, which changes no setting.

### 13. Cleanup

The `cleanup` function runs on `EXIT` trap (both success and failure). It kills the port-forward process, prints diagnostics on failure, removes the temporary file that holds the port-forward's output, and deletes the kind cluster.

## Assertion Logic

The test polls `GET http://localhost:18080/test/assertions` which returns JSON counters:

```json
{
  "registration_count": 1,
  "heartbeat_count": 3,
  "state_count": 1,
  "capabilities_count": 1,
  "metrics_count": 1,
  "logs_count": 1,
  "audit_count": 1,
  "local_metrics_count": 1,
  "local_logs_count": 1,
  "local_audit_count": 1
}
```

The test passes when all seven platform counters are >= 1 (initial assertions), and separately verifies that all three local endpoint counters are >= 1 (Phase 11):

| Counter | Meaning |
|---------|---------|
| `registration_count` | plexd called `POST /v1/register` |
| `heartbeat_count` | plexd called `POST /v1/nodes/{id}/heartbeat` |
| `state_count` | plexd called `GET /v1/nodes/{id}/state` |
| `capabilities_count` | plexd called `PUT /v1/nodes/{id}/capabilities` |
| `metrics_count` | plexd called `POST /v1/nodes/{id}/metrics` |
| `logs_count` | plexd called `POST /v1/nodes/{id}/logs` |
| `audit_count` | plexd called `POST /v1/nodes/{id}/audit` |
| `local_metrics_count` | plexd sent metrics to `POST /local/metrics` (TLS) |
| `local_logs_count` | plexd sent logs to `POST /local/logs` (TLS) |
| `local_audit_count` | plexd sent audit to `POST /local/audit` (TLS) |

## plexd Configuration

The ConfigMap is created inline by the test script (not from `deploy/kubernetes/plexd-config-configmap.yaml`) because the API URL must point to the in-cluster mock-api Service.

```yaml
api:
  base_url: http://mock-api.plexd-e2e:8080
registration:
  data_dir: /var/lib/plexd
node_api:
  data_dir: /var/lib/plexd
heartbeat:
  node_id: e2e-k8s-node
metrics:
  local_endpoint:
    url: https://mock-api.plexd-e2e:8443/local/metrics
    secret_key: local-bearer-token
    tls_insecure_skip_verify: true
log_fwd:
  local_endpoint:
    url: https://mock-api.plexd-e2e:8443/local/logs
    secret_key: local-bearer-token
    tls_insecure_skip_verify: true
audit_fwd:
  local_endpoint:
    url: https://mock-api.plexd-e2e:8443/local/audit
    secret_key: local-bearer-token
    tls_insecure_skip_verify: true
```

The bootstrap token is set via `kubectl create secret generic plexd-bootstrap --from-literal=token=e2e-test-token`.

## Configuration Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `CLUSTER_NAME` | `plexd-e2e` | Name of the kind cluster |
| `TIMEOUT` | `120s` | DaemonSet rollout timeout |

## Usage

```bash
make test-e2e-k8s
```

Or directly:

```bash
bash test/e2e/kubernetes/test.sh
```

Override configuration:

```bash
CLUSTER_NAME=my-cluster TIMEOUT=180s make test-e2e-k8s
```

### Prerequisites

- Docker
- [kind](https://kind.sigs.k8s.io/)
- `kubectl`
- `curl` and `jq` on the host

## Debugging Failures

**DaemonSet does not become ready:**

```bash
kubectl -n plexd-e2e describe daemonset/plexd
kubectl -n plexd-e2e logs -l app.kubernetes.io/name=plexd --tail=50
```

The DaemonSet uses `hostNetwork: true` with `dnsPolicy: ClusterFirstWithHostNet`. DNS resolution to the mock-api ClusterIP Service requires this policy. The plexd container also has `readOnlyRootFilesystem: true` and drops all capabilities except `NET_ADMIN`, `NET_RAW` and `NET_BIND_SERVICE`. Since kind nodes lack the WireGuard kernel module, the test validates manifest correctness and API communication — not tunnel creation.

**Assertions not met (counters stay at 0):**

```bash
kubectl -n plexd-e2e logs -l app.kubernetes.io/name=plexd --tail=100
kubectl -n plexd-e2e logs -l app.kubernetes.io/name=mock-api --tail=50
```

Common causes:
- DNS resolution failure — verify `dnsPolicy: ClusterFirstWithHostNet` is set on the DaemonSet.
- ConfigMap not mounted — check that the plexd pod has `/etc/plexd/config.yaml` with the correct `api.base_url`.
- Missing bootstrap token — the `PLEXD_BOOTSTRAP_TOKEN` env var must resolve from the `plexd-bootstrap` Secret.

**PlexdHook dispatch fails:**

```bash
kubectl -n plexd-e2e get jobs,pods -o wide
kubectl -n plexd-e2e describe jobs
kubectl -n plexd-e2e logs job/<name> -c hook
```

A hook pod waiting in `ErrImagePull` or `ImagePullBackOff` means the kubelet tried to pull the hook image: the digest alias described under [Image build and load](#_3-image-build-and-load) is missing on the node.

**`ntp_servers` does not read `applied`:**

```bash
curl -sS http://localhost:18080/test/last-request/agent-settings-status
docker exec plexd-e2e-control-plane cat /proc/sys/net/ipv4/ip_unprivileged_port_start
kubectl -n plexd-e2e logs -l app.kubernetes.io/name=plexd --tail=100 | grep ntp_servers
```

A `failed` entry carries the error in its `detail`. `bind: permission denied` means that the container lacks `NET_BIND_SERVICE`, and `bind: address already in use` that another program in the node's network namespace holds the port.

**Port-forward not reachable:**

The run ends with one of two `FAIL` lines, followed by the diagnostics. Their first section, `==> port-forward output:`, shows what `kubectl` printed.

`FAIL: kubectl port-forward to svc/mock-api exited with status 1 before localhost:18080 answered` means that `kubectl` gave up. Common causes and what `kubectl` reports for them:
- `address already in use`: another program holds host port 18080, for example a Docker or systemd suite that is still running.
- `services "mock-api" not found`: the Service is missing from the namespace.
- `pod is not running`: the mock-api pod has not started yet or has ended.

`FAIL: kubectl port-forward to svc/mock-api did not answer on localhost:18080 within 30s` means that `kubectl` kept running, but no request got through. If its only line is `Forwarding from [::1]:18080 -> 8080`, another program holds port 18080 on `127.0.0.1`.

Check that mock-api is healthy:

```bash
kubectl -n plexd-e2e get pods -l app.kubernetes.io/name=mock-api
```

**Cluster not cleaned up:**

The cleanup trap runs on `EXIT`, but if the script is killed with `SIGKILL`, run manually:

```bash
kind delete cluster --name plexd-e2e
```

## Diagnostics Output

On any failure, the `print_diagnostics` function outputs:

| Command | Purpose |
|---------|---------|
| `kubectl port-forward -n plexd-e2e svc/mock-api 18080:8080` | What the port-forward has printed, without its `Handling connection` lines; shown once the port-forward has started |
| `kubectl get pods -n plexd-e2e -o wide` | Pod status and node assignment |
| `kubectl get jobs,pods -n plexd-e2e -o wide` | PlexdHook Jobs beside the pods they run |
| `kubectl describe jobs -n plexd-e2e` | PlexdHook Job conditions and events |
| `kubectl describe daemonset/plexd -n plexd-e2e` | Scheduling events and conditions |
| `kubectl logs -l app.kubernetes.io/name=plexd --tail=50` | Recent plexd agent logs |
| `kubectl logs -l app.kubernetes.io/name=mock-api --tail=50` | Recent mock-api server logs |

## Key Files

| File | Purpose |
|------|---------|
| `test/e2e/kubernetes/test.sh` | Orchestration script (build, deploy, assert, cleanup) |
| `test/e2e/kubernetes/mock-api-manifests.yaml` | mock-api Deployment + ClusterIP Service |
| `test/e2e/kubernetes/Dockerfile.hook` | PlexdHook image (`busybox:1.37.0-musl` plus a `LABEL`), built and loaded so the fixtures can name it by digest |
| `test/e2e/mockapi/Dockerfile` | Mock API image |
| `test/e2e/mockapi/mockapi.go` | Mock API server with `/test/assertions` endpoint |
| `deploy/docker/Dockerfile` | plexd production image |
| `deploy/kubernetes/*.yaml` | Production manifests applied by the test |
| `Makefile` | `test-e2e-k8s` target |

## See also

- [Docker E2E Test](docker-e2e-test.md) — Docker Compose-based E2E test
- [Kubernetes DaemonSet Deployment Reference](../deployment/kubernetes-deployment.md) — Production manifest reference
