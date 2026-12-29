---
title: E2E Workflow
package: .github/workflows
feature: PXD-0041
---

# E2E Workflow

The `.github/workflows/e2e.yml` workflow runs all four E2E test suites, Docker, Kubernetes, systemd and desktop, as parallel GitHub Actions jobs. It triggers on pull requests when relevant source paths change, and on manual dispatch.

## Trigger Configuration

The workflow uses a path-filtered `pull_request` trigger. It does not run on pushes to `main`: a `pull_request` run tests the merge result, so the suites have already run against the commit the merge produces. `workflow_dispatch` runs them against any branch on demand, unfiltered by path.

The filtered paths:

| Path | Rationale |
|------|-----------|
| `cmd/**` | CLI and entrypoint changes |
| `internal/**` | Core agent logic |
| `deploy/**` | Dockerfiles, systemd units, Kubernetes manifests |
| `test/e2e/**` | E2E test scripts and fixtures |
| `Dockerfile` | Root Dockerfile (if present) |
| `.github/workflows/e2e.yml` | Self-trigger for workflow changes |

Changes to `docs/`, `README.md`, `.planwerk/`, or other non-runtime files do **not** trigger the workflow.

## Jobs

All four jobs run in parallel on `ubuntu-latest`. `docker-e2e` and `kubernetes-e2e` have `timeout-minutes: 30`. `systemd-e2e` has `timeout-minutes: 45`, because its agent settings phase waits for a 30-second trial, five starts of the unit and pulls paced by 30-second heartbeats, and its time server phase for checks of UDP port 123 that are 30 seconds apart, a heartbeat interval without a report and five more starts. `desktop-e2e` has `timeout-minutes: 45` too, since it runs the phases of new desktops as well. No `needs:` dependencies exist between them.

### docker-e2e

Runs the Docker Compose-based E2E test.

| Step | Action |
|------|--------|
| Checkout | `actions/checkout` (pinned SHA) |
| Setup Go | `actions/setup-go` with `go-version: '1.27'` |
| Run tests | `make test-e2e-docker` |
| Capture logs | `docker compose logs` (on failure) |
| Upload artifact | `docker-e2e-logs` (on failure) |

### kubernetes-e2e

Runs the kind-based Kubernetes E2E test.

| Step | Action |
|------|--------|
| Checkout | `actions/checkout` (pinned SHA) |
| Setup Go | `actions/setup-go` with `go-version: '1.27'` |
| Install kind | `go install sigs.k8s.io/kind@v0.27.0` |
| Run tests | `make test-e2e-k8s` |
| Capture logs | `kubectl logs` + `kubectl describe` (on failure) |
| Upload artifact | `kubernetes-e2e-logs` (on failure) |

### systemd-e2e

Runs the systemd-in-Docker E2E test.

| Step | Action |
|------|--------|
| Checkout | `actions/checkout` (pinned SHA) |
| Setup Go | `actions/setup-go` with `go-version: '1.27'` |
| Run tests | `make test-e2e-systemd` |
| Capture logs | `docker logs` for both containers (on failure) |
| Upload artifact | `systemd-e2e-logs` (on failure) |

### desktop-e2e

Runs the [desktop sessions](../desktop/desktop-sessions.md) suite in an Ubuntu container with systemd, logind and real sessions on `seat0`, and the new desktops plexd starts there. It sets up no Go, because every binary and test builds in Docker.

| Step | Action |
|------|--------|
| Checkout | `actions/checkout` (pinned SHA) |
| Run tests | `make test-e2e-desktop`, with `LOG_DIR` set to `desktop-e2e-logs` in the runner's temporary directory (`runner.temp`) |
| Upload artifact | `desktop-e2e-logs` (on failure) |

The suite writes its logs to `LOG_DIR` itself, on every way out, so the job has no capture step.

## Artifact Upload on Failure

Each job but `desktop-e2e` captures logs with `if: failure()` before uploading via `actions/upload-artifact`. Log capture uses `|| true` to handle cases where the test script's trap handler has already cleaned up resources.

| Job | Artifact name | Contents |
|-----|---------------|----------|
| docker-e2e | `docker-e2e-logs` | Docker Compose service logs |
| kubernetes-e2e | `kubernetes-e2e-logs` | plexd pod logs, mock-api logs, DaemonSet description, pod status |
| systemd-e2e | `systemd-e2e-logs` | mock-api container logs, systemd container logs |
| desktop-e2e | `desktop-e2e-logs` | the containers' logs, the Node's journals, the new desktops' journal included, logind's sessions, the test windows' output, the viewer's reports and pictures, and the output of the gated tests |

To download artifacts from a failed run, navigate to the workflow run in the Actions tab and find the artifacts listed at the bottom of the run summary page.

## Action Versions

All actions use pinned SHAs matching the project convention:

| Action | SHA | Version |
|--------|-----|---------|
| `actions/checkout` | `34e114876b0b11c390a56381ad16ebd13914f8d5` | v4.3.1 |
| `actions/setup-go` | `40f1582b2485089dde7abd97c1529aa768e1baff` | v5.6.0 |
| `actions/upload-artifact` | `ea165f8d65b6e75b540449e92b4886f43607fa02` | v4.6.2 |

## Makefile Targets

| Target | Command |
|--------|---------|
| `test-e2e-docker` | `bash test/e2e/docker/test.sh` |
| `test-e2e-k8s` | `bash test/e2e/kubernetes/test.sh` |
| `test-e2e-systemd` | `bash test/e2e/systemd/test.sh` |
| `test-e2e-desktop` | `bash test/e2e/desktop/test.sh` |

## See also

- [Docker E2E Test](docker-e2e-test.md) — Test implementation details
- [Kubernetes E2E Test](kubernetes-e2e-test.md) — kind cluster setup and manifests
- [Systemd E2E Test](systemd-e2e-test.md) — systemd container and service lifecycle
- [Desktop E2E Test](desktop-e2e-test.md): sessions on seat0, the viewer and the phases
- [CI Workflow](ci-workflow.md) — Lint and unit test workflow
