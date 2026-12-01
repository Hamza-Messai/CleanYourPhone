# Knowledge Source and Pack Lifecycle

Status: implemented in the trust-store/application API; no CLI or MCP review/activation command is exposed yet.

## Security boundary

A valid Ed25519 signature establishes the exact payload's publisher provenance under the configured release-key trust chain. It is **not** an editorial safety verdict and does not activate the pack.

This lifecycle currently accepts only explicitly registered **community repository** sources. Imported pack metadata cannot claim to be official, bundled, or reviewed. External imports and user-created packs remain non-activatable in this release. The bundled baseline remains compiled application data and is handled separately.

## Lifecycle

1. Register a community source with validated source metadata. Registration is idempotent only for identical metadata.
2. Verify the signed pack against the persisted keyring, source anti-rollback sequence, source revocation state, and fresh signed revocation snapshot. The exact payload and signed manifest are persisted atomically with the anti-rollback checkpoint.
3. The pack enters `pending` review. Signature verification does not promote editorial trust.
4. A local reviewer explicitly approves or rejects the exact source/pack/version/SHA-256 digest. Notes and an optional reviewer label are recorded in an append-only review history; the label is descriptive and **not authentication evidence**.
5. Activation requires the exact digest to be approved, the source enabled, the pack unexpired, a fresh revocation snapshot, no effective source revocation, and a successful signature/payload re-verification against the current trust store.
6. Deactivation removes the active pointer and records history. Source disable deactivates all packs from that source; re-enable never activates them automatically.
7. Rollback selects a previously activated version that remains approved and valid, then re-verifies it before moving the active pointer.

The active-pack loader revalidates every active pack as a set. If any active pack is expired, disabled, revoked, tampered, or cannot be verified against fresh revocation state, the loader fails closed instead of returning a partial active set.

## Persistence and limits

Source registration, exact payload bytes, signed manifests, current review decisions, append-only review history, active pointers, and activation history are persisted in SQLite trust-store schema v9. Storage is bounded to 256 registered community sources, 128 pack versions, and 64 MiB of stored pack payloads. Schema v1–v8 databases migrate forward without replacing pinned roots or trust state.

This API is not yet wired into CLI or MCP user workflows. The CLI and MCP continue to analyze only the bundled baseline; MCP agents cannot mark packs reviewed or activate them. A future trusted host UI must expose the review surface and confirm the exact pack digest before invoking the lifecycle API.

This batch does not add trusted operator authentication, a trusted confirmation surface, OS key-store integration, or a durable authenticated reviewer identity. Those remain separate security gates. No pack contains executable instructions, and activation does not authorize or execute Android device changes.
