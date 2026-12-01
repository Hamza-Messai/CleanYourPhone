# Signed Knowledge Repository and Revocation Protocol

Status: protocol and trust-boundary specification. The bounded HTTPS repository client, signed-index discovery, content-addressed staging, ETag/cache binding, durable anti-rollback, and explicit refresh hosts exist. Automatic pack activation is not performed by refresh.

## 1. Security model

A knowledge pack is an immutable byte payload plus a signed manifest. Ed25519 verification proves that a configured release key signed the manifest and that the manifest binds the exact payload digest. It does not prove the pack is safe, reviewed, complete, or eligible for a cleanup action.

The trust chain is:

1. The application starts with its compiled, fingerprint-checked production root bundle; test environments use separate disposable roots. The initial production root and its bootstrap contract are documented in [PRODUCTION_ROOT_TRUST.md](PRODUCTION_ROOT_TRUST.md).
2. A root signs a release-key rotation statement to authorize a release public key.
3. A release key signs each pack manifest.
4. A root may sign a key-revocation statement or a source-revocation statement.
5. The local trust store verifies signatures and persists key/source revocations and accepted per-source sequence numbers.
6. The application performs schema validation and a separate editorial/source-policy review.
7. Only a separately reviewed and explicitly activated pack may be supplied to analysis.

No downloaded document may add or replace a trust root. A valid signature never bypasses the central safety policy.

## 2. Pack transport format

A repository release consists of two files:

- `manifest.json`: UTF-8 JSON representation of `SignedKnowledgePack` (`manifest` plus `signature_hex`).
- `pack.json`: exact UTF-8 JSON payload bytes whose SHA-256 digest appears in the signed manifest.

The signed bytes are produced by `SignedPackManifest::signing_bytes()`, not by serializing JSON. JSON is a transport encoding only. The verifier rejects unknown fields, malformed metadata, unsupported client versions, expired manifests, digest mismatch, pack identity mismatch, invalid signatures, and non-increasing per-source sequences.

The payload is limited to 16 MiB by the verifier. A repository client must apply a bounded response size before buffering a payload and must not extract archives or execute content.

## 3. Key rotation and key revocation

Key rotation uses `KeyRotationStatement`. The statement binds the root key ID, sequence, and new release public key. Only an active pinned root may authorize a release key. A key ID cannot be reused. Root-key succession is a separate `RootRotationStatement`: the outgoing root signs a distinct successor root and a future effective sequence; the successor takes over exactly when the outgoing root is revoked. Production startup replays the persisted signed root-rotation log from the compiled anchor and rejects extra, missing, or modified root records.

Key revocation uses `KeyRevocationStatement`. The root signature binds the revoked key ID, effective sequence, issuance timestamp, and reason. The effective sequence is inclusive. The final active root cannot be revoked.

Private keys are never stored in the application database. Root signing should remain offline. Release signing keys must be kept separate from root keys. Test keys are disposable and must never be shipped as production trust anchors.

## 4. Source revocation

`SourceRevocationStatement` is an offline, root-signed statement containing:

- `root_key_id`
- `source_id`
- `effective_sequence` (inclusive)
- `issued_at_unix`
- `reason`
- `signature_hex`

The signature covers a domain-separated canonical binary representation, not JSON formatting. The trust store verifies the root signature and persists the statement digest and public statement metadata. A duplicate or replacement statement for the same source is rejected; this implementation intentionally has no un-revoke operation.

When a pack is verified, its source is checked against the persisted source-revocation table. Packs at or above the effective sequence are rejected. Older sequence numbers remain subject to the normal anti-rollback high-water mark and will normally be rejected if a newer sequence was already accepted.

Source revocations are additive and fail closed once received. However, an offline client cannot know about a revocation it has not downloaded. Therefore **offline signature validity is not proof of current revocation status**.

## 5. Revocation freshness policy for a future repository client

Before a remotely sourced pack is newly activated, the client must successfully obtain and validate a current revocation snapshot. If the snapshot cannot be refreshed, is malformed, rolls back, or is older than the configured freshness window, activation must be blocked. Cached packs may remain available for read-only inspection with an explicit stale-status warning, but must not be treated as eligible for new cleanup decisions.

Recommended initial policy:

- Revocation freshness window: 24 hours.
- Persist last successful refresh time and a monotonic repository revocation-snapshot sequence.
- Snapshot sequence must be signed by a pinned root and must strictly increase.
- Apply all included statements transactionally; a partial snapshot must never advance the freshness checkpoint.
- Never delete an already-applied revocation because it is absent from a later snapshot.
- A revoked or expired release key/source remains rejected even if a later repository response omits the revocation.
- Local clock rollback, future-dated snapshot metadata, or an unavailable trusted time source must fail closed for activation.

The local trust store verifies root-signed snapshot envelopes, enforces a monotonic snapshot sequence and maximum 24-hour validity, and persists revocations plus the freshness checkpoint atomically. The bounded HTTPS client and durable conditional-response cache are implemented; refresh is invoked explicitly by CLI or MCP (optionally at MCP startup). New pack verification and active-pack loading fail closed when the signed snapshot is stale. Refresh stages/verifies metadata but does not automatically activate packs.

## 5.1 Signed revocation snapshot envelope (implemented foundation)

The local verifier now accepts a `SignedSourceRevocationSnapshot` envelope containing a root key ID, monotonically increasing snapshot sequence, issuance and expiry timestamps, an ordered list of source-revocation statements, and a root signature.

The canonical signature input is domain-separated and binds the snapshot metadata, each statement's canonical bytes, and each statement signature. Source IDs must be strictly sorted and unique. The snapshot signature and every included root-signed source statement are verified before any database changes are committed.

The trust-store schema is now version 4. A successful snapshot is applied in one SQLite transaction: all new source revocations are persisted and the snapshot sequence/freshness checkpoint advances together. A conflicting replacement, invalid statement, or non-increasing snapshot sequence aborts the transaction. Existing revocations are additive and are never removed merely because a later snapshot omits them.

The current policy enforces a maximum 24-hour validity interval. The snapshot must not be future-dated, expired, or older than 24 hours at verification time. The database also persists the last observed trust-check time and rejects local wall-clock rollback relative to that checkpoint. Signed pack acceptance now fails closed if no fresh verified snapshot is present. This establishes a local freshness gate, but it does not make an offline client aware of a revocation that has not yet been downloaded.

## 6. Download and cache requirements

A future repository client must:

- Use HTTPS with normal certificate validation; no insecure fallback.
- Accept only configured repository origins and fixed release paths.
- Bound redirects, response bytes, timeouts, and concurrent requests.
- Treat URLs and metadata as untrusted input; reject path traversal and archive extraction.
- Download to a temporary file, verify digest/signature, parse and validate, then atomically move to a content-addressed cache.
- Keep downloaded, cryptographically verified, editorially reviewed, and active states distinct.
- Never activate on download or successful signature verification alone.
- Avoid telemetry and never upload local device inventory or package data.
- Expose the exact source, version, digest, signer key ID, expiry, and review state to the local operator.

A bounded HTTPS repository client is now included. A root-signed discovery index now advertises a bounded, sorted list of pack manifest references. Each entry binds source ID, pack ID, version, pack sequence, manifest path, and the SHA-256 of the exact manifest response bytes. The index uses a domain-separated canonical Ed25519 signature, a maximum 24-hour validity interval, and a monotonically increasing sequence persisted in trust-store schema v8. The client verifies and durably accepts the index before returning it, then checks each indexed manifest's exact-byte digest and identity before returning its release-signed envelope. It can fetch a structurally validated signed-pack manifest envelope, persists ETag validators and exact index/index-bound manifest response bytes in SQLite, revalidates cached content and signed bindings before accepting 304 reuse, and retries only transient GET transport/server failures with a fixed maximum of three attempts. It is configured with one HTTPS base origin, disables redirects, applies connection/total timeouts, rejects traversal/absolute endpoint paths, and streams snapshot and payload responses under strict size limits. Root-signed snapshots are passed to `SignedKnowledgeService` for signature, sequence, and freshness validation. Payload downloads are checked against the expected SHA-256 and staged in the content-addressed cache; successful staging does not mean signature verification or activation. The first source-pinned production root and explicit trust-store bootstrap entrypoint are implemented. Signed root rotation statements and a replay-verified SQLite root lineage now exist; a separately signed/versioned HTTPS root-bundle update channel, lost-root recovery, OS key-store/ACL integration, host startup/resume invocation, authenticated backup/tamper-evident audit, and explicit reviewed-pack activation remain unimplemented. Schema v8 also persists separate retry checkpoints for revocation and index refreshes; deterministic exponential backoff starts at 30 seconds and caps at six hours, stores no raw error text, and is cleared only after successful acceptance. Backoff deferral is an error to callers, preserving fail-closed activation behavior. Durable ETag/cache coordination is implemented for signed indexes and index-bound manifests. The cache is not a trust root: on 304, exact bytes are rehashed and checked against the persisted accepted index checkpoint or current root-signed index entry. Release-signature and payload verification remain separate.

## 7. Local trust database

The SQLite trust store persists public keys, key revocation state, source revocations, and per-source anti-rollback sequence checkpoints. Verification and sequence advancement happen in one transaction. The database contains no private key material.

The application must choose a private per-user data directory and enforce host-OS file permissions. OS key-store integration, database encryption/authentication, tamper-evident audit, authenticated backup/restore, and platform-specific ACL verification are not implemented yet. Do not accept a database file supplied by an untrusted party.

## 8. Activation boundary

Signature verification and source revocation are necessary but insufficient for activation. Activation must remain a separate explicit operation that requires schema validity, reviewed source policy, compatibility coverage, complete dependency/service evidence where required, and the central risk policy. Community content remains inactive by default.

The current application service exposes verification and durable revocation APIs. It does not add verified packs to the analysis registry, change trust labels to reviewed, or authorize any device mutation.


## 9. Production root bootstrap

The first production Ed25519 root public key is pinned in the knowledge crate. Its raw 32-byte public key is decoded, fingerprinted with SHA-256, and compared to the compiled fingerprint before a `PinnedKey` is returned. `SqliteTrustStore::open_production` supplies this bundle only to the existing database initialization path. It seeds a new database but does not replace roots in an existing database. See [PRODUCTION_ROOT_TRUST.md](PRODUCTION_ROOT_TRUST.md) for the exact public fingerprint, custody requirements, and limitations. The private root key is never part of the repository or trust database.


## 9. Application refresh coordination

Root-key rotation is now represented by a domain-separated Ed25519 `RootRotationStatement`. The outgoing active root signs a successor root and an effective sequence; the successor becomes valid exactly as the outgoing root is revoked. The trust store commits the transition and its signed statement log atomically. Production opening replays that log from the compiled root and compares the resulting root-key records with persisted records. This is continuity-preserving rotation only: it does not recover a lost/compromised sole root. The HTTPS client can retrieve an ordered JSON array of up to 64 rotation statements from a configured relative endpoint (maximum 256 KiB, HTTPS-only origin, redirects disabled, bounded timeout/response). An empty array is a valid no-op. Each statement must be signed by the currently active outgoing root. Exact statements already present in the durable rotation log are idempotently accepted only when both the parsed statement and its signing-byte digest match; a conflicting statement at the same effective sequence fails closed. New statements are committed individually, so if a later statement fails an accepted prefix remains committed. This permits a publisher to serve the same complete bounded chain on later startup/resume attempts without treating exact replays as new transitions. This endpoint is not an authenticated root-bundle recovery channel and does not run automatically.

The application layer exposes a deterministic `RepositoryRefreshPolicy` and `refresh_due` coordinator. Missing, invalid, future-dated, expired, or metadata expiring within six hours is considered due. Revocation snapshots are fetched before the signed repository index. A failure returns an error; callers must block new activation. CLI invokes this only through the explicit refresh command; MCP can opt into fail-closed startup refresh. This is invocation-based: durable retry/backoff is stored in SQLite, but no background task, timer, or OS resume scheduler is installed, and no downloaded pack is activated.
## 8. Reviewed community-pack lifecycle

SQLite trust-store schema v9 persists registered community sources, exact verified payload bytes and signed manifests, pending/approved/rejected review state, append-only review history, active pack pointers, and activation history. A pack is staged only after signature, source anti-rollback, and fresh revocation checks succeed. Activation requires explicit approval for the exact payload SHA-256, an enabled community source, an unexpired manifest, a fresh snapshot, no effective source revocation, and a fresh signature/payload re-verification. Deactivation and rollback are explicit; source disable deactivates all of its packs and re-enable does not reactivate them. The active-pack loader validates the entire active set and fails closed if any record is stale or invalid.

Only community sources can be registered through this lifecycle. Repository metadata cannot self-assert official status; the bundled baseline remains application-controlled. External imports and user-created packs are not activatable. The lifecycle API is not exposed through CLI/MCP yet, and those hosts continue to analyze the bundled baseline. Reviewer labels are descriptive, not authenticated identity. See [KNOWLEDGE_LIFECYCLE.md](KNOWLEDGE_LIFECYCLE.md).
