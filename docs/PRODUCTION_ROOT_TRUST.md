# Production Root Trust Bootstrap

Status: the first production Ed25519 root public key is pinned in source. This document describes the trust boundary; it does not authorize pack activation or Android device changes.

## Pinned root

| Field | Value |
|---|---|
| Key ID | `root-168f760836b17abc` |
| Algorithm | Ed25519 |
| Public key (raw 32-byte hex) | `2dcdf1857c4fc69dadcd38e5420d61521e1170adee077a970354de56ee71819f` |
| SHA-256 fingerprint (raw public-key bytes) | `168f760836b17abc01019b08dbf3ef427ffd5da857cd8b47e05b4f6b139809fb` |
| First valid sequence | `1` |
| Role | Root |

The application-side bundle constructor recomputes SHA-256 from the decoded 32-byte public key and rejects the bundle if it differs from the pinned fingerprint. It also validates the Ed25519 public key and keyring invariants. The key ID is derived from the first 16 hexadecimal fingerprint characters.

## Bootstrap API

Use `clean_your_phone_trust_store::SqliteTrustStore::open_production(path)` when creating the production trust store. It supplies the compiled root bundle to the existing initialization path.

- On a new database, the root is inserted as the initial trust anchor.
- On an existing database, persisted roots are retained; the supplied bundle does not silently replace them. `open_production` additionally verifies that every compiled production root is present byte-for-byte in a verified signed rotation lineage and at least one active successor root remains. If not, it returns `ProductionRootMismatch` and refuses to open the store.
- Existing databases retain their persisted roots; the bootstrap parameter never replaces them. The production entrypoint rejects a legacy database that does not contain the compiled root and a verifiable signed rotation chain matching all persisted root records. The application must inspect and migrate legacy trust state through a separately reviewed procedure before treating it as production-pinned. An existing valid but different root set is not automatically reconciled with this compiled bundle.
- Test fixtures must continue using disposable test roots and `open_in_memory`; never reuse production signing material in tests.

## Key custody and recovery

- Only public key bytes and their fingerprint are committed to this repository.
- The matching Ed25519 private root key must remain offline and encrypted under the owner's custody. Never add it to Git, SQLite, logs, issue comments, chat, or a release artifact.
- Root signing should be performed on an offline, controlled machine. Release signing keys remain separate and should be rotated independently.
- Losing the private root key prevents the owner from authorizing future root-controlled key lifecycle statements. Keep a tested, encrypted offline backup under separate physical custody.
- Root-key rotation now has a signed, domain-separated statement: the outgoing root signs at a sequence where it is valid; the successor root becomes valid at a strictly later effective sequence; the outgoing root is revoked at that same effective sequence. The trust store appends the signed statement and updates both key records in one SQLite transaction. On production open, the application replays the chain from the compiled root and compares the resulting root records byte-for-byte with the database. An unrecorded or forged root insertion therefore fails closed. This is continuity-preserving rotation, not lost-key recovery: if the only active root private key is lost or compromised before a valid successor is installed, this protocol cannot recover trust.

## Limits

This pinning establishes which public key the application trusts; it does not prove that a signed knowledge pack is safe, reviewed, compatible, or suitable for cleanup. It does not add an activation path. The first root is embedded in source and is not yet delivered through a separately signed, versioned root-bundle update channel. Existing trust databases are not automatically migrated to this root. The shared runtime now prepares a per-user default trust database path and applies restrictive Unix permissions; Windows uses APPDATA and inherited ACLs without validating them. MCP can perform an opt-in fail-closed startup refresh. OS key-store integration, authenticated backup/restore, tamper-evident database history, and automated lost-root recovery remain separate work.

The public-key fingerprint is an integrity identifier, not a secret. Matching the supplied fingerprint confirms the exact public-key bytes; it does not independently prove possession of the corresponding private key or establish identity through a separate channel. Never publish or request the private key or its passphrase.


## Existing database migration boundary

`SqliteTrustStore::open` remains the generic compatibility API for explicit test or migration workflows. Production application wiring must use `open_production`. A legacy database without the pinned production root is rejected rather than silently trusted, rewritten, or merged. A separately reviewed migration tool must authenticate the operator, verify a root-authorized migration statement or require a clean re-provisioning decision, preserve an auditable backup, and fail closed on ambiguous root sets. No automatic root reconciliation is provided.


## Refresh and root lifecycle boundary

The application now has an invocation-based metadata refresh coordinator. It refreshes revocation snapshots before repository indexes when their signed expiry is within six hours, absent, invalid, or stale. SQLite schema v8 persists separate retry state for each stream and applies deterministic exponential backoff from 30 seconds to a six-hour cap; successful acceptance clears that stream's retry state. A refresh deferred by backoff fails closed. The MCP host supports an opt-in fail-closed startup refresh; CLI refresh remains explicit. There is no background timer, daemon, or OS resume scheduler. Root rotation statements are distributed through the bounded HTTPS feed and applied through the durable trust-store API. Lost-root recovery is governed by `docs/ROOT_RECOVERY_POLICY.md`: no unsigned reset or remote replacement root is accepted. Recovery requires a separately reviewed application release that pins a new root. This is a manual policy, not an automated recovery channel.


## Signed root rotation protocol

A RootRotationStatement is signed by the currently trusted outgoing root and binds its key ID, signing sequence, effective sequence, successor key ID, public key bytes, and successor validity start. The signing sequence must be at or after the last accepted root-rotation checkpoint; the effective sequence must be strictly later. The successor must be a valid Ed25519 root key and becomes active exactly when the outgoing root is revoked.

The SQLite trust store records each signed statement in an ordered root-rotation log and applies the old-root revocation, successor insertion, and log append atomically. Production opening starts from the compiled fingerprint-pinned root, replays every signed rotation statement, and requires the replayed root set to match the persisted root rows exactly. The compiled root may therefore remain in the database as a revoked historical anchor after a valid rotation.

This protocol does not distribute statements, recover a lost private key, or establish a multi-party emergency recovery policy. Those remain explicit owner/security design work. Never send the private root key to the application or repository; only the signed public statement is consumed.
