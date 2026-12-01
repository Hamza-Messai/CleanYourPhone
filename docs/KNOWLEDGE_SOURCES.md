# Knowledge source registry and evidence policy

This document records authoritative upstream references and the limits of what each source can establish. A source being official for one fact does not make it authoritative for unrelated claims.

## Approved reference sources

| Source | Appropriate use | Does not establish |
|---|---|---|
| Android Open Source Project — build numbers and device codenames | Android API/build mapping and Google device codename pairs | OEM package removability, app dependency graphs, or current state on an individual device |
| Android Developers — ADB / Package Manager reference | Supported package-manager command semantics and operation constraints | Whether an operation is safe for a particular OEM build or user configuration |
| F-Droid signed repository index and metadata | Third-party app metadata, versions, repository provenance, and signer information after signature verification | Whether an app is safe to remove from an Android system image or whether it is depended on by OEM services |

## Primary references

- AOSP build numbers and device codenames: https://source.android.com/docs/setup/reference/build-numbers
  - The current bundled Pixel profile snapshot was transcribed from the device-codename table last updated 2026-09-10.
  - The bundled profile data is static and must be refreshed only through reviewed source updates.
- Android Debug Bridge and Package Manager reference: https://developer.android.com/tools/adb
  - The documentation distinguishes package disable/enable operations from destructive commands such as clearing package data or uninstalling.
  - This reference documents command behavior, not the product's authorization policy.
- F-Droid APIs and signed repository indexes: https://f-droid.org/docs/All_our_APIs/
  - F-Droid explicitly recommends verifying signed index files against a pinned repository signer for security-sensitive use.
  - Its per-package display API is not an authenticity mechanism.
  - Signed index entry points include `entry.jar`, `entry.json`, and `entry.json.asc`; the repository index also provides signed index formats.
- F-Droid signing process: https://f-droid.org/docs/Signing_Process/
  - Repository-index signing and APK signing are distinct trust statements.
  - Private repository signing keys require long-term protection and backup planning.

## Data ingestion rules

1. Fetch only from an explicitly allow-listed HTTPS source.
2. Enforce response, archive, record-count, and decompression limits before parsing.
3. Verify the cryptographic signature against a separately pinned key before parsing or activating signed content.
4. Reject unknown, expired, rotated-away, or revoked keys; revocation must take effect before a source is used for resolution.
5. Treat unsigned imports as unverified. Schema validation never promotes trust.
6. Preserve the exact source ID, key ID, source version, record ID, content digest, retrieval time, and compatibility scope.
7. Preserve conflicting claims. Do not resolve conflicts by source display name, self-asserted trust label, or confidence alone.
8. Keep source activation separate from download and verification. A verified pack is not automatically activated.
9. Never interpret pack content as commands, shell fragments, executable policy, or authorization.
10. Device package dependency/service assertions require evidence from the relevant Android/OEM build or reproducible device inventory. Third-party app catalogs cannot establish system dependency completeness.

## Signature verification implementation status

The knowledge crate now provides an Ed25519 verification foundation for exact pack bytes. Its canonical manifest binds source/pack identity, version, sequence, SHA-256 payload digest, release key ID, creation/expiry times, and minimum client version. Root-authorized release-key addition and key revocation update an in-memory keyring. Verification remains separate from schema validation, editorial review, and source activation.

This is not a production trust deployment: no production root public key is pinned, no private key is stored in the repository, no durable high-water sequence or revocation state is provided, no repository fetcher exists, and no verified pack is activated. Gate A remains incomplete until these controls and the readiness-checklist acceptance criteria are delivered.

## Durable trust-state implementation status

A dedicated clean-your-phone-trust-store crate persists public signing keys, root-authorized key revocations, root-signed source revocations, and per-source monotonic accepted sequence numbers in SQLite. Signature verification and sequence advancement are committed atomically. Source revocations are immutable and reject packs at or above their inclusive effective sequence. The application layer exposes a signed-knowledge verification service, but does not activate verified packs or promote editorial trust. Only public keys and revocation statement digests are stored; private keys are never persisted.

The trust store schema migrates from versions 1, 2, and 3 to version 4. Root-signed revocation snapshots now have a monotonic sequence and a maximum 24-hour validity window; snapshot revocations and freshness checkpoints are committed atomically. New signed pack acceptance fails closed without a fresh verified snapshot and rejects wall-clock rollback relative to the last persisted trust check. Signed metadata rejects unknown fields. The repository protocol and recommended 24-hour revocation freshness policy are documented in `docs/SIGNED_KNOWLEDGE_REPOSITORY.md`; the freshness snapshot, network downloader, OS-specific file ACLs, OS credential/key store, authenticated backup/restore, tamper-evident database history, and explicit pack activation are not implemented. Keep the database in a private per-user data directory and never accept a database supplied by an untrusted party.

## Current implementation boundary

- The bundled baseline contains 32 exact Google Pixel model/codename profiles based on the AOSP reference, constrained to the project's Android API 30+ analysis floor.
- The bundled package catalog remains intentionally small. It must not be expanded with speculative OEM/system-package classifications or guessed dependency/service edges.
- The parser validates schema and normalizes provenance; cryptographic verification is provided separately by the signed knowledge verifier and durable trust store.
- Pinned public roots, delegated release-key rotation, key revocation, and root-signed source revocation statements are implemented as verification/storage primitives. Production root provisioning and remote snapshot retrieval/automatic refresh are not yet implemented. Locally, signed snapshot verification, monotonic sequence persistence, and the maximum 24-hour freshness gate are implemented.
- No network repository client or automatic source activation service is implemented. Read `docs/SIGNED_KNOWLEDGE_REPOSITORY.md` for the protocol and remaining gates.
- No package catalog from F-Droid is currently imported or treated as system-package knowledge.
- All external source content remains advisory evidence. The central Rust safety policy remains the sole authority for action eligibility.
