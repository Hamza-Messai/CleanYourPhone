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
- On an existing database, persisted roots are retained; the supplied bundle does not silently replace them. `open_production` additionally verifies that every compiled production root is already present, active, and byte-for-byte identical. If not, it returns `ProductionRootMismatch` and refuses to open the store.
- Existing databases retain their persisted roots; the bootstrap parameter never replaces them. The production entrypoint rejects a legacy database that does not already contain the compiled active root. The application must inspect and migrate legacy trust state through a separately reviewed procedure before treating it as production-pinned. An existing valid but different root set is not automatically reconciled with this compiled bundle.
- Test fixtures must continue using disposable test roots and `open_in_memory`; never reuse production signing material in tests.

## Key custody and recovery

- Only public key bytes and their fingerprint are committed to this repository.
- The matching Ed25519 private root key must remain offline and encrypted under the owner's custody. Never add it to Git, SQLite, logs, issue comments, chat, or a release artifact.
- Root signing should be performed on an offline, controlled machine. Release signing keys remain separate and should be rotated independently.
- Losing the private root key prevents the owner from authorizing future root-controlled key lifecycle statements. Keep a tested, encrypted offline backup under separate physical custody.
- A future root-key replacement requires an explicitly designed and reviewed root-rotation/recovery protocol. Do not edit the compiled root in place as an ad hoc recovery operation.

## Limits

This pinning establishes which public key the application trusts; it does not prove that a signed knowledge pack is safe, reviewed, compatible, or suitable for cleanup. It does not add an activation path. The first root is embedded in source and is not yet delivered through a separately signed, versioned root-bundle update channel. Existing trust databases are not automatically migrated to this root. Repository freshness scheduling, durable ETag/cache binding, OS key-store integration, protected data-directory ACLs, tamper-evident database history, and authenticated backup/restore remain separate work.

The public-key fingerprint is an integrity identifier, not a secret. Matching the supplied fingerprint confirms the exact public-key bytes; it does not independently prove possession of the corresponding private key or establish identity through a separate channel. Never publish or request the private key or its passphrase.


## Existing database migration boundary

`SqliteTrustStore::open` remains the generic compatibility API for explicit test or migration workflows. Production application wiring must use `open_production`. A legacy database without the pinned production root is rejected rather than silently trusted, rewritten, or merged. A separately reviewed migration tool must authenticate the operator, verify a root-authorized migration statement or require a clean re-provisioning decision, preserve an auditable backup, and fail closed on ambiguous root sets. No automatic root reconciliation is provided.


## Refresh and root lifecycle boundary

The application now has an invocation-based metadata refresh coordinator. It refreshes revocation snapshots before repository indexes when their signed expiry is within six hours, absent, invalid, or stale. SQLite schema v7 persists separate retry state for each stream and applies deterministic exponential backoff from 30 seconds to a six-hour cap; successful acceptance clears that stream's retry state. A refresh deferred by backoff fails closed. Host startup/resume integration remains required; no background timer, daemon, or OS scheduler exists. This coordinator does not rotate roots or update the compiled root bundle. Root rotation/recovery and a separately signed root-bundle update channel remain future Gate A work.
