---
title: Registration
package: internal/registration
feature: PXD-0002
---

# Registration

The `internal/registration` package handles node self-registration and bootstrap authentication with the Plexsphere control plane. It resolves a bootstrap token, generates a Curve25519 keypair, registers with the control plane, persists the resulting identity, and arms the shared API client with the NSK bearer envelope.

## Config

`Config` holds registration parameters passed to the `Registrar` constructor. Config loading is the caller's responsibility.

| Field                             | Type            | Default                        | Description                                |
|-----------------------------------|-----------------|--------------------------------|--------------------------------------------|
| `DataDir`                         | `string`        | —                              | Data directory for identity files (required)|
| `ProjectID`                       | `string`        | —                              | Platform project UUID to register into (required for fresh registration)|
| `ResourceHandle`                  | `string`        | —                              | Platform Resource handle to bind to (required for fresh registration)|
| `RequestedResourceID`             | `string`        | —                              | Optional resource ID override when substrate naming differs from the handle|
| `TokenFile`                       | `string`        | `/etc/plexd/bootstrap-token` (Linux) | Path to bootstrap token file ([per platform](configuration.md#platform-defaults)) |
| `TokenEnv`                        | `string`        | `PLEXD_BOOTSTRAP_TOKEN`        | Environment variable for bootstrap token   |
| `TokenValue`                      | `string`        | —                              | Direct token value override                |
| `UseMetadata`                     | `bool`          | `false`                        | Enable cloud metadata source for registration inputs|
| `MetadataTokenPath`               | `string`        | `/plexd/bootstrap-token`       | Metadata key path for bootstrap token      |
| `MetadataTimeout`                 | `time.Duration` | `2s`                           | Timeout for metadata service requests      |
| `MaxRetryDuration`                | `time.Duration` | `5m`                           | Maximum retry duration for transient errors; a wait on `429 token_rate_limited` does not count|

```go
cfg := registration.Config{
    DataDir: "/var/lib/plexd",
}
cfg.ApplyDefaults() // sets TokenFile, TokenEnv, the metadata paths, MetadataTimeout, MaxRetryDuration
if err := cfg.Validate(); err != nil {
    log.Fatal(err) // DataDir is required
}
```

`Validate` only enforces `DataDir`. `ProjectID` and `ResourceHandle` are
required inputs but are validated at fresh-registration time, not during config
parsing: if either is missing, `Register` fails before any HTTP call with an
error naming the config key, CLI flag, and environment variable.

## TokenResolver

Resolves the bootstrap token by checking sources in priority order. The first non-empty result wins.

### Source Priority

1. **Direct value** — `Config.TokenValue`
2. **File** — `Config.TokenFile` (content trimmed of whitespace)
3. **Environment variable** — `os.Getenv(Config.TokenEnv)` (trimmed)
4. **Metadata service** — via `MetadataProvider` interface (only if `Config.UseMetadata` is true)

### Token Validation

- Non-empty
- Maximum 512 bytes
- Printable ASCII only (bytes 0x20–0x7E)

### TokenResult

| Field      | Type     | Description                                    |
|------------|----------|------------------------------------------------|
| `Value`    | `string` | The resolved token value                       |
| `FilePath` | `string` | Non-empty if token was read from a file        |

`FilePath` is used by the `Registrar` to remove the token file after successful registration, or to empty it when it cannot be removed, as under plexd's systemd unit, which keeps `/etc` read-only and grants write access to the token file alone. The resolver skips an empty file, so an emptied token is never read again.

```go
resolver := registration.NewTokenResolver(&cfg, nil) // nil = no metadata provider
result, err := resolver.Resolve(ctx)
if err != nil {
    // error lists all attempted sources
}
```

### MetadataProvider

Pluggable interface for cloud-specific value resolution. A single call reads one
value (bootstrap token, project ID, resource handle, or requested resource ID)
from the metadata service at the given path.

```go
type MetadataProvider interface {
    ReadValue(ctx context.Context, path string) (string, error)
}
```

The concrete implementation `IMDSProvider` reads the value at any metadata path
from cloud instance metadata services (IMDSv2 with IMDSv1 fallback). See [Cloud-Init Deployment Reference](../deployment/cloud-init-deployment.md) for details.

`ResolveValue` layers config over metadata for `project_id`, `resource_handle`,
and `requested_resource_id`: a non-empty direct config value always wins;
otherwise, when `UseMetadata` is `true`, the value at the corresponding
metadata path is read. A path the metadata service does not serve
(`ErrMetadataNotFound`) means "not provisioned" and yields an empty string, so
optional inputs stay optional. Every other read error is returned — a transient
IMDS failure must not be reported as a missing config setting.

`plexd up` and `plexd join` attach an `IMDSProvider` automatically when
`use_metadata` is `true`; no wiring is required to provision registration
inputs through instance metadata.

## GenerateKeypair

Generates a Curve25519 keypair for WireGuard mesh encryption.

- Private key: 32 random bytes from `crypto/rand`, clamped per Curve25519 spec
- Public key: derived via `curve25519.X25519(privateKey, Basepoint)`
- Private key never leaves the node and is never logged

```go
keypair, err := registration.GenerateKeypair()
if err != nil {
    log.Fatal(err)
}
pubKeyBase64 := keypair.EncodePublicKey() // standard base64, 44 characters
```

### Keypair

| Field        | Type     | Description                     |
|--------------|----------|---------------------------------|
| `PrivateKey` | `[]byte` | 32-byte clamped Curve25519 key  |
| `PublicKey`  | `[]byte` | 32-byte derived public key      |

## NodeIdentity

Holds the registration identity of a node after successful enrollment.

| Field              | Type     | JSON Tag             | Persisted To            |
|--------------------|----------|----------------------|-------------------------|
| `NodeID`           | `string` | `"node_id"`          | `identity.json`         |
| `MeshIP`           | `string` | `"mesh_ip"`          | `identity.json`         |
| `SigningPublicKey`  | `string` | `"signing_public_key"`| `identity.json` + `signing_public_key` |
| `SigningKeyID`     | `string` | `"signing_key_id"`   | `identity.json`         |
| `DomainMeshCIDR`   | `string` | `"domain_mesh_cidr"` | `identity.json`         |
| `PrivateKey`       | `[]byte` | `"-"` (excluded)     | `private_key` (base64)  |
| `NodeSecretKey`    | `string` | `"-"` (excluded)     | `node_secret_key`       |
| `PullSignatureRequired` | `bool` | `"pull_signature_required,omitempty"` | `identity.json`, absent while `false` |

`SigningKeyID` is the key id used for rotation-aware verification of control
plane signatures (e.g. `did:web:plexsphere.com#key-2026-04`); `DomainMeshCIDR`
is the domain mesh address range (e.g. `100.64.0.0/10`). Both are read from the
`POST /v1/register` response. Legacy `identity.json` files written before these
keys existed still load — the missing fields decode as empty strings.

`SigningPublicKey` and `SigningKeyID` hold the signing key that registration
handed out until a state pull carries another. The pull
(`GET /v1/nodes/{node_id}/state`) carries the Domain signing key in its
`signing_key` block; when the verifier accepts a pulled key that differs from
the persisted pair, `plexd up` writes it into `identity.json` and the
`signing_public_key` file with [`CommitSigningKey`](#commitsigningkey), so
plexd starts from that key after a restart. A `null` or absent block keeps the
persisted pair. Unless `tunnel.session_signing_public_key` is set, Linux's
socket-activated session helper pins the identity's signing key on its first
run, so a helper that has not pinned yet pins the key plexd last persisted. A
helper that already pinned keeps its pin (see
[Trust anchor](../networking/secure-access-tunneling.md#trust-anchor)).

`MeshIP` holds the address registration handed out until a state pull moves the
node. Every pull carries the node's mesh address as `mesh_ip`; when it differs
from the persisted one, `plexd up`'s mesh address handler writes it into
`identity.json` with [`CommitMeshIP`](#commitmeship), once the mesh interface
took it, or at once when plexd cannot apply it while it runs. plexd then
starts from that address after a restart, and the registrar logs
`existing identity loaded` with `node_id` and `mesh_ip`. An empty or absent
member keeps the persisted address (see
[Mesh address changes](../networking/wireguard.md#mesh-address-changes)).

`PullSignatureRequired` records that the control plane signs every state pull.
Registration sets it from the `pull_signed` member of the `POST /v1/register`
response, and [`CommitPullSignatureRequired`](#commitpullsignaturerequired)
sets it after the first state pull whose signature verified. `plexd up` hands
it to the client's [`SetPullVerification`](control-plane-client.md#signed-pull)
as `Required` and logs it as `pull_signature_required` on its `registered`
line, so a node that holds it refuses a pull without a valid signature from its
first pull on, a restart included. The other commits write it back as loaded,
so only a fresh registration writes it anew. A release that predates the member
ignores it.

### Data Directory Layout

```
{data_dir}/
├── identity.json        (0600) — NodeID, MeshIP, SigningPublicKey, SigningKeyID, DomainMeshCIDR, PullSignatureRequired
├── private_key          (0600) — base64-encoded Curve25519 private key
├── node_secret_key      (0600) — NSK (standard base64); source of the bearer envelope
└── signing_public_key   (0600) — control plane signing public key
```

- Directory created with `0700` permissions if missing
- All files written atomically (temp file + fsync + rename)
- `PrivateKey` and `NodeSecretKey` use `json:"-"` tags to prevent accidental JSON serialization

`SaveIdentity` writes the whole group at registration, and four functions
rewrite part of it later. `CommitRotatedKey` rewrites `private_key` and
`identity.json`'s `last_rotation` after a mesh key rotation.
`CommitSigningKey` rewrites the `signing_public_key` file and `identity.json`'s
`signing_key_id` and `signing_public_key` when a state pull carries a new
signing key. `CommitMeshIP` rewrites `identity.json`'s `mesh_ip` when a state
pull moves the node to another mesh address. `CommitPullSignatureRequired` sets
`identity.json`'s `pull_signature_required` after the first state pull whose
signature verified. All four re-read the group first and write back every field
they do not own as loaded.

### BearerToken

Assembles the `Authorization` bearer credential the control plane admits on
every post-registration call:

```
nsk_<env>_<base64url(node_id_bytes(16) || nsk_plaintext_bytes(32))>
```

The payload is exactly 48 bytes — the node's UUID followed by the decoded
NSK — encoded with unpadded base64url; plexd stamps `plexd` as the `<env>`
segment, which the control plane treats as informational. The raw base64 NSK
string is never presented as a bearer; the control plane refuses it with
`401`. Both registrar paths (fresh registration and resuming a persisted
identity) arm the shared API client with this envelope, and an identity whose
`node_id` is not a canonical UUID cannot form it — the registrar treats such
an identity like corrupt identity files and re-registers.

```go
bearer, err := identity.BearerToken()
```

### SaveIdentity / LoadIdentity

```go
// Persist after registration
err := registration.SaveIdentity("/var/lib/plexd", identity)

// Load on restart
identity, err := registration.LoadIdentity("/var/lib/plexd")
if errors.Is(err, registration.ErrNotRegistered) {
    // no identity files — need to register
}
```

`LoadIdentity` reads the signing public key twice, from `identity.json` and
from the `signing_public_key` file. When the two differ:

- With a key in `identity.json`, it keeps `identity.json`'s pair and logs
  `signing_public_key file differs from identity.json, using identity.json` at
  Warn with `file_value` and `json_value`. One atomic write holds that pair's
  id and key together, while the file can hold a key a crash left behind:
  `CommitSigningKey` writes the file before `identity.json`, so a crash between
  the two writes leaves the file with the new key and `identity.json` with the
  old pair. The next start seeds the verifier from the old pair, walks the key
  changes of a signed pull from it (see
  [Key changes](event-verification.md#key-changes)), and commits the pulled key
  again.
- With no key in `identity.json`, as in an identity written before the member
  existed, it takes the file's key and logs
  `signing_public_key file differs from identity.json, using file value` at
  Warn with the same keys.

### CommitSigningKey

```go
func CommitSigningKey(dataDir, keyID, publicKey string) error
```

Persists a Domain signing key learned after registration. `plexd up` calls it
when a state pull carries a `signing_key` the verifier accepts and that differs
from the pair the identity files hold. A failure logs
`signing key not persisted; retrying on the next pull` at Warn, and plexd
retries the commit on every pull until it succeeds.

Holding the lock that `SaveIdentity` and `CommitRotatedKey` also take, it
re-reads the identity group with `LoadIdentity`, writes the
`signing_public_key` file, then rewrites `identity.json` with the new
`signing_key_id` and `signing_public_key`. Every other field, `last_rotation`
included, is written back as loaded. When `LoadIdentity` fails, for example
with `ErrNotRegistered` on an empty data directory, it returns an error that
starts with `registration: commit signing key:` and wraps that failure, and it
writes nothing. A crash between the two writes leaves the file with the new key
and `identity.json` with the old pair, which `LoadIdentity` then keeps (see
[SaveIdentity / LoadIdentity](#saveidentity-loadidentity)). The next start
walks the key changes of a signed pull from that pair, and the pulled key
differs from it, so `plexd up` commits the key again.

### CommitMeshIP

```go
func CommitMeshIP(dataDir, meshIP string) error
```

Persists a mesh address learned after registration, the `mesh_ip` a state pull
carried, so a restart brings the mesh interface up with it rather than with the
address registration handed out. `plexd up`'s mesh address handler calls it
when the pulled address differs from the one it last persisted (see
[Mesh address changes](../networking/wireguard.md#mesh-address-changes)). A
failure logs `mesh address not persisted; retrying on the next pull` at Warn,
and plexd retries the commit on every pull until it succeeds.

Holding the lock that `SaveIdentity`, `CommitRotatedKey` and
`CommitSigningKey` also take, it re-reads the identity group with
`LoadIdentity`, sets `mesh_ip` and writes `identity.json` alone with
`fsutil.WriteFileAtomic`, at mode `0600`. Every other field, `last_rotation`
included, is written back as loaded, and the three key files are not written.
Like `CommitRotatedKey` it skips the remove-first step of `SaveIdentity`, so a
crash never leaves the node without an identity. Every error starts with
`registration: commit mesh ip:`:

| Condition | Result |
|---|---|
| `meshIP` is empty | `registration: commit mesh ip: mesh_ip is empty`, and nothing is written, because `LoadIdentity` refuses an identity without a mesh IP |
| `LoadIdentity` fails, for example with `ErrNotRegistered` on an empty data directory | An error that wraps that failure, and nothing is written |
| The write fails, for example on a data directory at mode `0500` | An error that wraps the write's failure; `identity.json` reads as before |

### CommitPullSignatureRequired

```go
func CommitPullSignatureRequired(dataDir string) error
```

Persists that the control plane signs every state pull, as `identity.json`'s
`pull_signature_required`, so a restart refuses a pull without a valid
signature from its first pull on. `plexd up` passes it to the client as
`PullVerification.OnRequired`, which the client calls after the first verified
pull of a node that did not require the signature yet (see
[Signed Pull](control-plane-client.md#signed-pull)). A failure logs
`pull signature requirement not persisted; retrying on the next signed pull`
at Warn, and the client calls it again after each verified pull until it
succeeds. The requirement holds in memory for the run either way.

Holding the lock that `SaveIdentity`, `CommitRotatedKey`, `CommitSigningKey`
and `CommitMeshIP` also take, it re-reads the identity group with
`LoadIdentity`, sets `pull_signature_required` and writes `identity.json` alone
with `fsutil.WriteFileAtomic`, at mode `0600`. Every other field,
`last_rotation` included, is written back as loaded, and the key files are not
written. Like `CommitRotatedKey` it skips the remove-first step of
`SaveIdentity`, so a crash never leaves the node without an identity. Every
error starts with `registration: commit pull signature requirement:`. When
`LoadIdentity` fails, for example with `ErrNotRegistered` on an empty data
directory, the error wraps that failure and nothing is written.

## ErrNotRegistered

Sentinel error returned by `LoadIdentity` when identity files are absent from the data directory.

```go
var ErrNotRegistered = errors.New("registration: node is not registered")
```

Supports `errors.Is` matching:

```go
if errors.Is(err, registration.ErrNotRegistered) {
    // proceed with fresh registration
}
```

## Registrar

Orchestrates the complete registration lifecycle: check existing identity, resolve token, generate keypair, register with retries, persist identity, clean up token file, and arm the client with the bearer envelope.

### Constructor

```go
func NewRegistrar(client *api.ControlPlane, cfg Config, logger *slog.Logger) *Registrar
```

- Applies config defaults
- Logger tagged with `component=registration`
- Optional: call `SetMetadataProvider`, `SetClock`, `SetRateLimitObserver`
  after construction (the `plexd up` / `plexd join` commands call
  `SetMetadataProvider` for you when `use_metadata` is enabled)

### Register

```go
func (r *Registrar) Register(ctx context.Context) (*NodeIdentity, error)
```

Orchestration flow:

![The registration flow between the Registrar, the TokenResolver, the control plane and the disk. The Registrar calls LoadIdentity() on the disk. If an identity exists, the disk returns the NodeIdentity, the Registrar builds the bearer envelope with BearerToken(), sets it as the auth token and returns the cached identity. If the node is not registered, the disk returns ErrNotRegistered. The Registrar then resolves the bootstrap token from the TokenResolver, which returns the token and its source; generates a keypair; and resolves project_id, resource_handle and requested_resource_id, which come from the config or IMDS. It fails fast if project_id or resource_handle is missing and uses one nonce for the whole registration. It posts to /v1/register without an Authorization header and with the bootstrap token in the body, retrying with backoff for at most 5 minutes, rate-limit waits excluded. The control plane returns node_id, mesh_ip, signing_public_key, signing_key_id, nsk, peer_snapshot and domain_mesh_cidr. The Registrar builds the NodeIdentity and the bearer envelope, saves the identity to the disk with an atomic write, removes or empties the token file if the token was file-based, and sets the bearer envelope as the auth token.](../../diagrams/core-registration-flow.svg)

1. **Load existing identity** — if it loads and `identity.BearerToken()` succeeds, arm the client with `client.SetAuthToken(bearer)` and return (idempotent, no HTTP call)
2. **Corrupt or unusable identity** — identity files that fail to load, or an identity whose `node_id` is not a canonical UUID and so cannot form the bearer envelope. Log `corrupt identity files, proceeding with fresh registration` at Warn and proceed with fresh registration. An absent `identity.json` (`ErrNotRegistered`) logs nothing
3. **Resolve bootstrap token** — via `TokenResolver.Resolve`
4. **Generate Curve25519 keypair**
5. **Resolve registration inputs** — `project_id`, `resource_handle`, and `requested_resource_id` via `ResolveValue` (direct config value, else IMDS). Each required input is checked as soon as it resolves, so a missing `project_id` fails before the later metadata lookups run
6. **Fail fast** — return an error before any HTTP call if `project_id` or `resource_handle` is empty
7. **Send the register call without a credential** — `POST /v1/register` is unauthenticated (`security: []`); the bootstrap token travels in the request body. `ControlPlane.Register` marks the request with `withoutAuth`, which leaves the `Authorization` header off this one request. The client's token is not changed: whatever it holds is not sent, and a registration that fails leaves the client as it was.
8. **POST /v1/register with retry** — one UUIDv4 nonce per logical registration, reused across attempts; exponential backoff on transient errors, and a wait without a time limit on `429 token_rate_limited` (see [Rate-limited bootstrap token](#rate-limited-bootstrap-token)). The nonce is replay protection, not an idempotency key: a nonce the control plane has already recorded is answered with `403 nonce_collision`, so retrying a request that may already have been committed is denied rather than granted a second node. The nonce is never persisted — after a restart it could only produce that denial, so a fresh registration starts with a fresh nonce
9. **Build NodeIdentity** from response + private key, with `pull_signed` as `PullSignatureRequired` — `nsk` must decode from standard-padded base64 to a 32-byte AES-256-GCM key, or registration fails before anything is persisted. `identity.BearerToken()` assembles the bearer envelope here: a `node_id` that is not a canonical UUID fails registration with `registration: node_id "<id>" is not a canonical UUID`, also before anything is persisted
10. **Persist identity** atomically to data directory
11. **Remove token file** if token was file-based. When the unlink fails, the file is truncated to zero bytes and `token file emptied, it could not be removed` is logged at Info; only when that fails too is `failed to delete token file` logged at Warn, with `truncate_error`. A file that is already gone logs nothing, and no outcome is fatal
12. **Arm the client with the bearer envelope** — `client.SetAuthToken(bearer)`, the envelope from step 9, and log `registration successful` at Info with `node_id`, `mesh_ip` and `pull_signed`

### Retry Logic

The control plane returns errors as RFC 9457 `application/problem+json`. plexd
classifies each failure on its HTTP status and optional machine-readable `code`
member (via `api.ClassifyError`); unknown codes are tolerated. No error answer
counts as a **redemption** of the bootstrap token, so a stopped or retried
attempt leaves the token as it was.

| Status | Problem `code`(s) | plexd behavior |
|--------|-------------------|----------------|
| `400` | `public_key_invalid` (or none) | Stop — invalid request |
| `401` | — | Stop — bootstrap token rejected |
| `403` | `kind_mismatch`, `project_mismatch`, `token_consumed`, `token_expired`, `token_revoked`, `nonce_collision` | Stop — terminal denial; `token_consumed` means the token reached the redemption limit of its BootstrapToken policy |
| `404` | `resource_not_found` | Stop — resource unresolved |
| `409` | — | Stop |
| `422` | — | Stop — invariant violation |
| `429` | `token_rate_limited` | Wait the `Retry-After` header with no time limit, then send the same request again (see [Rate-limited bootstrap token](#rate-limited-bootstrap-token)) |
| `429` | any other, or none | Retry, honoring the `Retry-After` header within `Config.MaxRetryDuration` |
| `503` | `pool_exhausted`, `subrange_exhausted`, `allocator_contention` | Retry with backoff |
| `500` | — | Retry with backoff |
| Network / transport error | — | Retry with backoff |

Backoff parameters (consistent with `internal/api/ReconnectEngine`):

| Parameter         | Value  |
|-------------------|--------|
| Base interval     | 1s     |
| Multiplier        | 2x     |
| Max interval      | 60s    |
| Jitter            | ±25%   |
| Timeout           | `Config.MaxRetryDuration` (default 5m); a `429 token_rate_limited` wait does not count, and the budget restarts after it |

#### Rate-limited bootstrap token

A BootstrapToken policy on the control plane can limit how often one token is redeemed, for example once per hour. A registration over that limit answers `429` with the problem code `token_rate_limited` and a `Retry-After` header in whole seconds. The token is valid and the refusal did not count as a redemption, so plexd waits and then sends the same request again, with the same nonce and public key:

- The wait is the `Retry-After` value. A hint below one second (an absent, zero, negative or non-integer header, or an oversized one whose conversion to a duration wraps below a second) counts as none, and the wait is the backoff interval instead, 1s doubling up to 60s.
- A hint above 720 hours, the longest window a BootstrapToken policy can state, is cut to 720 hours.
- Each wait grows by a random amount of up to a tenth of it, at most 30 seconds, so Nodes that share a token do not all ask again in the same second. The wait is never shortened.
- The wait does not count against `Config.MaxRetryDuration`, and the budget starts again when the wait ends. A registration goes through as many waits as the policy asks for.
- Each wait logs one Warn line, `registration rate limited by the bootstrap token policy, waiting`, with `attempt`, `retry_after` (the hint, `0s` when absent), `delay` (the wait), `retry_at` (when plexd asks again, in UTC, RFC 3339) and `error`. The token never appears in it.
- The function passed to `SetRateLimitObserver` is called with `true` when a wait starts and with `false` when it ends, whether its time passed or the context ended it. `plexd up` passes the health listener's mark, so `/readyz` answers `not ready: registration rate limited` during each wait (see [health](configuration.md#health)).
- A cancelled context ends the wait at once.

Restarting plexd asks again at once, with a fresh nonce, and the control plane answers with the hint that holds then. That is the way to pick up a policy the Project administrator loosened in the meantime. `plexd join` waits the same way and reports the wait in its log only.

A `429` with any other code, such as the per-IP limiter's `rate_limited`, or with none, says nothing about the token and keeps the budget: its wait is capped at what is left of `Config.MaxRetryDuration`.

### IsRegistered

```go
func (r *Registrar) IsRegistered() bool
```

Returns `true` if valid identity files exist in `Config.DataDir`.

### Usage Example

```go
// Create control plane client
cpClient, err := api.NewControlPlane(api.Config{
    BaseURL: "https://api.plexsphere.com",
}, "1.0.0", slog.Default())
if err != nil {
    log.Fatal(err)
}

// Create registrar
reg := registration.NewRegistrar(cpClient, registration.Config{
    DataDir:        "/var/lib/plexd",
    ProjectID:      "0190a8b8-a0c0-7a0a-8a0a-a0a0a0a0a0a0",
    ResourceHandle: "edge-router-01",
}, slog.Default())

// Run registration (idempotent — skips if already registered)
identity, err := reg.Register(ctx)
if err != nil {
    log.Fatalf("registration failed: %v", err)
}

log.Printf("registered as %s with mesh IP %s", identity.NodeID, identity.MeshIP)
// The client now presents the NSK bearer envelope (identity.BearerToken())
```

### Auth Token Lifecycle

| Phase                    | `Authorization` header  |
|--------------------------|-------------------------|
| Before registration      | none: a new client holds no token |
| During POST /v1/register | none: `withoutAuth` leaves the header off this request, whatever the client holds; the bootstrap token is in the body |
| After registration       | `Bearer nsk_plexd_<...>`, the envelope from `BearerToken()` |
| On restart (cached)      | the same `nsk_plexd_<...>` envelope, built from the `node_id` in `identity.json` and the `node_secret_key` file |
