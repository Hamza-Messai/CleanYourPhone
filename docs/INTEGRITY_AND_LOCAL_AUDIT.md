# Local database integrity and audit foundation

Status: initial Gate C foundation. This document describes the implemented boundary; it does not claim Gate C completion.

## Host-protected integrity key

The durable approval database can provision one random 256-bit integrity key per canonical database path. The key is stored in the host credential manager, not in SQLite:

- Windows: Windows Credential Manager through the native keyring backend.
- macOS: Keychain through the native keyring backend.
- Linux: Secret Service. A running, unlocked Secret Service is required. Other host operating systems are rejected at compile time rather than silently using the crate's mock credential store.

The application serializes first-time provisioning by holding an SQLite IMMEDIATE transaction while it checks or creates the credential. Secret buffers are explicitly zeroized after transfer into the short-lived key wrapper, and the wrapper zeroizes its key bytes when dropped. The keyring API is synchronous; hosts should call these storage operations off latency-sensitive UI threads. A non-secret SHA-256 fingerprint is stored in the database to detect a missing, replaced, or mismatched credential. If the credential store is unavailable, locked, unsupported, or inconsistent, the operation fails closed. The application does not fall back to a key file, environment variable, database-stored key, or plaintext password.

An existing database whose credential has disappeared is not silently re-keyed. A credential left behind after an interrupted first-time provisioning with no matching database metadata is treated as an orphan and requires explicit recovery. There is no key export or automatic key rotation in this slice.

## Authenticated audit chain

Audit records are serialized as bounded JSON and linked by HMAC-SHA-256. Each MAC commits to a domain separator, contiguous sequence number, timestamp, event type, previous MAC, and exact payload bytes. The store verifies the existing chain before appending and verifies all records when requested. No records are silently evicted; the configured hard limit rejects further appends.

This protects retained records against undetected content edits, reordering, and deletion from the middle of the chain. **It does not detect truncation of a suffix or deletion of the entire audit table**, because this slice does not maintain an independently updated external head anchor. A later Gate C slice must add an atomic/recoverable external checkpoint before describing the audit as fully tamper-evident.

## Explicit non-capabilities

- Existing session and approval JSON rows remain opaque and unverified. This work does not authenticate those rows or connect them to approval services.
- The key protects only the audit-chain MACs; it does not encrypt SQLite contents.
- This is not an authenticated backup/restore implementation.
- No audit retention or pruning is implemented.
- The key-provisioning and audit methods are crate-internal and no CLI/MCP entrypoint exposes them. A future application-owned audit service must accept typed, privacy-reviewed events rather than arbitrary caller-supplied payloads.
- No native operator authentication, trusted human confirmation, package revalidation, or device mutation is enabled.

The branch includes host-only regression tests for a valid chain, payload tampering, and missing sequence detection; these tests have not been run. The new `keyring` and `zeroize` dependencies were not resolved into `Cargo.lock` in this GitHub-only session; the lockfile must be refreshed before merge.

A successful integrity-audit verification is not a trusted approval and never authorizes an Android operation.

## Validation state

Per the owner’s direction for this implementation pass, no local Rust commands, formatting, Cargo dependency resolution, tests, Clippy, emulator checks, or GitHub Actions runs were performed. `Cargo.lock` has not been refreshed for the added `keyring` and `zeroize` dependency graph. This branch is an unvalidated implementation draft and must not be treated as merge-ready or release-ready until the lockfile and required validation are completed.
