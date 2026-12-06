# Security Readiness Checklist — Authentication, Signed Knowledge, Execution and Recovery

> Status: planning and owner-input document  
> Baseline: `main` after PR #90 (`24c98dc`, 2026-12-03). Rust workspace validation run 47169699118 passed (format, strict Clippy, workspace tests). PR #82 adds Batch #89 validate/digest CLI; PR #83 adds Batch #84 SQLite storage; PR #84 adds Batch #85 OS credential-store key and HMAC audit chain; PR #85 adds Batch #86 live package identity; PR #86 adds Batch #89 deterministic export and offline signed inspection; PR #87 adds Batch #90 read-only GPUI views; PR #88 documents Gate B platform boundary; PR #89 reconciled docs; PR #90 pinned Rust 1.100.0 and wired protected durable-store integrity lifecycle audit events. Gate B remains unimplemented; Gate C remains partial; Gate D lacks emulator acceptance; no device mutation is authorized. Windows inherited APPDATA ACLs are not verified. Authenticated session/approval rows, external audit anchoring, authenticated backup/restore, and recovery remain incomplete.
> Scope: complete the security prerequisites for milestones 3–5. This document does not enable device mutation.

This document lists the decisions, material, and local checks the project owner should provide before implementation continues. **Do not send passwords, private keys, recovery codes, device serial numbers, or other secrets in GitHub issues, pull requests, or ChatGPT.** Public keys and non-secret policy choices are safe to share.

## 1. Current baseline and hard boundaries

Implementation update: PR #50 added Ed25519 signed-pack verification; PR #51 added the SQLite trust store; the current Gate A work adds root-signed source revocations, schema migration, and an application verification service. See `docs/SIGNED_KNOWLEDGE_REPOSITORY.md` for the current boundary and remaining work.

The repository already contains:
- Cryptographically random 256-bit nonces on authentication and confirmation challenges; authenticated-principal evidence is bound to the exact authentication nonce, and confirmation receipts are bound to the exact confirmation nonce. This is contract hardening only; it does not provide a production authenticator or trusted UI.

- Opaque contracts for `OperatorAuthenticator`, `HumanConfirmationProvider`, authenticated principals, confirmation challenges, and receipts.
- `TrustedApprovalCoordinator`, which orders authentication → exact-plan/device confirmation → approval.
- Process-local approval/session/challenge registries. They are bounded but disappear when the process exits.
- Read-only preflight capture and revalidation, including device/build identity and target-package observations.
- A pre-execution guard that revalidates approval and the read-only snapshot. Its result is an observation, not a reusable authorization token.
- A read-only ADB adapter. No install, uninstall, disable, enable, permission mutation, or arbitrary shell-write API is exposed.

Not implemented yet:

- Production authentication and a trusted human-confirmation adapter remain incomplete; PR #73 supplies the immutable view/cancellation contract, PR #74 adds host capability reporting and fail-closed providers, PR #75 specifies platform integration, and PR #88 documents the native-authentication boundary without implementing a production authenticator or trusted UI decision path.
- Stored session/approval/challenge snapshots exist but remain unverified. Batch #85 OS-protected integrity key and HMAC audit-chain foundation is merged (PR #84); CI recovery wires file-backed durable stores to provision/verify integrity on open and append bounded audit events for session/approval/challenge lifecycle operations through SqliteDurableApprovalStore::open_protected. Authenticated approval/session/challenge row payloads, external audit-head anchoring/suffix-truncation detection, encrypted/authenticated backup and restore, Windows ACL verification, key rotation/recovery, crash recovery, and production trusted-service wiring remain incomplete.
- Signed pack verification, pinned public keys, key rotation, key revocation, durable root-signed source revocation statements, signed revocation snapshot freshness, bounded HTTPS repository retrieval, and root-signed repository-index discovery with SQLite anti-rollback persistence now exist as foundations. The first source-pinned production root and SQLite-backed ETag/cache binding for signed indexes and index-bound manifests are implemented. The production trust-store entrypoint replays signed root rotations from the compiled root and rejects unrecorded root rows; legacy migration remains a separately reviewed operation. OS key-store integration, authenticated backup, tamper-evident audit, Windows ACL verification, automated lost-root recovery, and trusted host review UI/reviewer authentication remain unimplemented. PR #70 adds persistent community-source registration, exact-digest review decisions, explicit activation/deactivation, and rollback in SQLite schema v9; these APIs are not exposed to CLI/MCP and hosts still analyze the bundled baseline only. Unix default trust storage is restricted; MCP startup refresh is opt-in and fail-closed; the manual root-loss policy is documented. Durable retry/backoff exists, but it is invoked only when a host calls the refresh coordinator.
- Per-batch package version and signing-certificate revalidation.
- A bounded mutation executor, post-action verification, recovery journal, and rollback coordinator.

**Non-negotiable rule:** no mutation executor is to be enabled until the authentication, confirmation, persistence, signing/revocation, and revalidation gates in this document have passed review and tests. A mock provider, a boolean supplied by an agent, a successful schema parse, or a preflight snapshot must never be treated as authorization.

---

## 2. Owner decisions required before implementation

Please decide the following items. If unsure, accept the recommended default; the implementation plan can then be split into reviewed PRs.

### 2.1 Supported host operating systems

Recommended initial support:

- Windows 10/11 x64.
- Linux x86_64 (document supported desktop environments and secret-service availability).
- macOS arm64 and x86_64.

Owner action:

- [ ] Confirm the initial host OS list.
- [ ] Identify whether headless/server Linux is in scope. If yes, define how an operator unlocks and confirms actions without a desktop session.
- [ ] Confirm whether the CLI and MCP server are both allowed to request approvals, or whether approvals must be initiated only by a local interactive application.

Do not assume that an MCP client or agent has access to a trusted desktop session.

### 2.2 Authentication method

Authentication proves *which local operator is present*. It is separate from the approval of a particular cleanup plan.

Recommended direction:

1. Use the operating system's native user-verification facilities where available (for example, Windows Hello / Windows credential verification, macOS Keychain-backed user presence, and Linux desktop authentication facilities).
2. Keep provider implementations inside the trusted application boundary. The CLI/MCP caller must not construct an authenticated principal.
3. Require fresh user verification for sensitive approvals; do not silently reuse a long-lived login session.
4. Give every authenticated principal a bounded lifetime, issuer/method metadata, and revocation/session binding.
5. Fail closed if the host cannot provide the configured authentication method.

Owner action:

- [ ] Confirm whether OS-native authentication is the required method on all supported hosts.
- [ ] Confirm whether a password/passphrase fallback is allowed when native verification is unavailable. Recommended default: **no fallback that stores or handles the OS password**; fail closed and explain the missing host capability.
- [ ] Confirm the maximum authentication freshness window. Recommended starting point: 5 minutes for a sensitive approval, with re-authentication after expiry.
- [ ] Confirm whether multiple local operators/accounts must be supported from the first release.

Never provide OS passwords, PINs, biometric data, or recovery codes to the project. The application should delegate verification to the OS and receive only a success/failure result plus a scoped identity assertion.

### 2.3 Human confirmation surface

Human confirmation proves that a person saw the exact operation and deliberately accepted it. It is not the same as authentication.

Recommended direction:

- A trusted local surface owned by CleanYourPhone, separate from MCP tool arguments, agent messages, imported knowledge, and remote prompts.
- Show the selected device (manufacturer/model/build and a stable locally derived identifier), each package, the exact operation, risk, consequences, reversibility, and recovery limitations.
- Bind the confirmation challenge to the canonical plan digest, selected device, authenticated principal, challenge nonce, and short expiry.
- Require an explicit user gesture. No pre-checked controls, default-yes, silent timeout acceptance, or approval inferred from closing a window.
- Display a short challenge phrase/code in the trusted surface and require a deliberate confirmation action.
- Cancel if the plan, target device, or operation list changes. A changed plan requires a new challenge and a new approval.

Owner action:

- [ ] Confirm the first trusted surface: recommended **local OS-native confirmation window**. A future desktop GUI may replace its presentation, but must use the same Rust trust boundary.
- [ ] Confirm whether CLI-only approval is acceptable for headless hosts. Recommended default: no mutation approval on headless hosts until a separately trusted hardware-backed confirmation method is designed.
- [ ] Confirm the initial language(s) required for the confirmation screen.
- [ ] Confirm whether a separate confirmation for every package is required. Recommended default: one confirmation screen listing all items, with per-item selection unchecked by default and an explicit final review.

MCP may request a challenge and display its status. MCP must not be able to complete the challenge, submit a receipt, or provide a boolean/string that is interpreted as human consent.

### 2.4 Durable local state and key protection

Approvals, used challenge IDs, sessions, revocations, execution journals, and audit records must survive application restart without becoming forgeable.

Recommended direction:

- SQLite for transactional records and migration management.
- OS credential/key store for encryption and signing secrets (Windows DPAPI/Credential Manager, macOS Keychain, Linux Secret Service or an explicitly configured equivalent).
- Encrypt sensitive persisted records with an application data-encryption key protected by the OS key store. Never store the raw key beside the database.
- Use atomic transactions for approval creation, one-time challenge consumption, invalidation, and execution-journal transitions.
- If the key store is locked/unavailable, the database is corrupt, or a migration is uncertain, fail closed: do not approve or execute.
- Define retention, explicit operator export, secure deletion limitations, backup, and restore behavior before enabling persistence.
- Do not persist biometric data, OS passwords, PINs, or reusable authentication secrets.

Owner action:

- [ ] Confirm SQLite as the durable store. Recommended default: yes.
- [ ] Confirm whether Linux installations without Secret Service should be unsupported for mutation, or require an explicitly configured external key store. Recommended default: unsupported for mutation until configured.
- [ ] Confirm whether encrypted backup/export is required in the first executable release. Recommended default: encrypted export only, with a separate recovery secret held by the owner—not in the repository.
- [ ] Choose an audit retention period. Recommended starting point: 180 days, configurable, with explicit export before pruning.
- [ ] Confirm whether the application may keep a minimal non-sensitive audit summary after approval details expire.

The database is not a trust root. File permissions alone are not sufficient protection against a local process that can modify the database. Approval integrity must be protected by cryptographic authentication using a key held outside the database, and every record must be checked when loaded.

### 2.5 Signed knowledge repository and maintainers

Knowledge signatures establish that a particular publisher signed particular bytes. They do **not** prove that a package is safe to disable or that a dependency graph is complete.

Recommended first-release design:

- Ed25519 signatures over the exact immutable pack bytes (or a canonical, precisely specified manifest that includes the pack digest).
- A small, pinned root public-key set shipped with the application.
- Keep root private keys offline. Do not commit private keys, seed phrases, tokens, or signing credentials.
- Use a delegated online release key only if release automation requires it; constrain it to signing releases and allow the offline root to authorize, rotate, and revoke it.
- Signed metadata must include repository ID, pack ID/version, monotonically increasing sequence, content digest, key ID, creation/expiry, compatibility scope, and minimum supported client version.
- A separately signed revocation statement must be checked before a pack is considered trusted or active.
- Key rotation must be authorized by a currently trusted root (or a pre-defined threshold of roots); do not trust a new key merely because it is listed in a downloaded document.
- Verification, schema validation, source-policy checks, and activation are separate stages. Downloading or verifying a pack must not automatically activate it.
- Unknown, expired, revoked, malformed, rolled-back, or incorrectly signed metadata must be rejected.

Recommended key policy for a single-maintainer MVP:

- One offline Ed25519 root key with at least one securely stored offline backup.
- One separate release-signing key for routine releases, authorized by the root.
- A documented emergency revocation and root-rotation procedure.
- If multiple maintainers will publish security-sensitive data, move to a 2-of-3 root approval policy before accepting community-maintained signed packs.

Owner action:

- [ ] Confirm whether the repository will initially have one trusted publisher or multiple maintainers.
- [ ] Confirm the recommended Ed25519 + offline root + delegated release-key design.
- [ ] Decide where offline private keys and their backup will be stored. Keep this information private; share only the policy decision.
- [ ] Name the public maintainer identity/identities that should appear in the repository policy.
- [ ] Confirm whether third-party community packs may ever be activated by default. Recommended default: no; community packs remain untrusted until independently reviewed and explicitly enabled.
- [ ] Confirm whether the project will host its own knowledge repository or only verify manually downloaded packs initially.

Never upload a private signing key to GitHub, CI secrets for a free workflow, ChatGPT, or an issue attachment. The implementation can be developed and tested with throwaway test keys that are never trusted in production.

### 2.6 Initial executable operation scope

The first executor should support the smallest reversible operation set, not every ADB capability.

Recommended initial scope:

- A single, explicitly selected device.
- Disable one eligible user-installed package for the current Android user, only where the exact command semantics and package state are verified for that Android build.
- Re-enable that same package as the initial rollback action.
- No uninstall, data clear, cache clear, permission/AppOps mutation, root, shell scripts, system partition writes, or bulk operations in the first release.
- Stop immediately on any mismatch, unexpected output, timeout, disconnect, or verification failure.

Owner action:

- [ ] Confirm this narrow disable/enable-only scope for the first executor.
- [ ] Confirm whether the first release should support Android emulators only until the test matrix passes. Recommended default: emulator-first, then a dedicated test phone with no important personal data.
- [ ] Identify one or more spare/test devices and Android versions for later manual validation. Do not connect them now; this is a planning decision only.
- [ ] Confirm that user data backup is the owner's responsibility and that the product will not claim guaranteed app-data restoration.

---

## 3. Required implementation sequence and acceptance gates

The following order is intentional. Later stages must not bypass a failed earlier gate.

### Gate A — Signed knowledge and revocation

Implementation work:

1. Specify the exact signed manifest format, canonicalization rules, digest algorithm, signature envelope, size limits, and version/rollback rules.
2. Implement a verifier using a maintained Rust cryptography library. Avoid custom cryptographic primitives.
3. Add a pinned root-key registry with key IDs, validity windows, permitted roles, and revocation state.
4. Implement root-authorized release-key rotation and a signed revocation document.
5. Ensure revocation is evaluated before resolution/activation, including offline behavior and stale-revocation policy.
6. Keep fetched, verified, schema-valid, reviewed, and active states distinct. PR #70 implements a persistent community-only lifecycle; official source registration remains application-controlled and CLI/MCP cannot review or activate packs.
7. Add fixtures for valid signatures, tampering, unknown keys, revoked keys, expired metadata, rollback, key rotation, malformed manifests, oversized input, and conflicting source claims. PR #70 adds lifecycle regression coverage for pending-review rejection, approved activation, version rollback, and source disable/re-enable.

Acceptance:

- One-byte tampering invalidates the signature.
- Unknown, expired, revoked, or unauthorized keys never establish trust.
- A revoked source cannot contribute to active package resolution.
- An offline client follows a documented maximum revocation age; once stale, it refuses trust-sensitive activation.
- No downloaded pack can contain executable commands or alter central safety policy.

### Gate B — Production authentication and trusted confirmation

Implementation work:

1. Implement OS-specific authentication adapters behind the existing `OperatorAuthenticator` trait.
2. Keep adapter construction in trusted application wiring; do not expose it to CLI/MCP input.
3. Integrate the GPUI Kit v0.12.0 exact-plan review component with a trusted local confirmation surface behind `HumanConfirmationProvider`. The initial renderer from PR #76 is read-only and cannot mint evidence.
4. Bind every challenge to principal, exact canonical plan digest, device identity, operation list, nonce, and expiry.
5. Enforce single-use challenge consumption transactionally.
6. Ensure cancellation, window close, process interruption, or provider errors reject the approval.
7. Add integration tests using OS test facilities where available and negative tests for forged, replayed, expired, wrong-device, wrong-plan, and wrong-principal evidence.

PR #76 introduces the independent GPUI desktop crate and a renderer for the immutable exact-plan view. This is not Gate B acceptance evidence: native authentication, trusted Confirm/Cancel handling, close/Escape cancellation, provider wiring, and end-to-end nonce/plan/device tests remain outstanding.

Acceptance:

- A caller cannot mint an authenticated principal or confirmation receipt.
- MCP/agent input cannot complete a challenge.
- A challenge cannot be replayed after process restart.
- Any changed plan/device/operation invalidates the challenge.
- Unsupported host authentication fails closed.

### Gate B platform implementation blocker and required boundary

The detailed host contract is in [Native Host Authentication](NATIVE_HOST_AUTHENTICATION.md). The Rust workspace has `unsafe_code = "forbid"`. Windows desktop UserConsentVerifier uses the desktop interop method with an owning `HWND`; the current Rust binding marks the call unsafe. Do not weaken the workspace lint or hide FFI behind an unreviewed helper crate. Select a maintained safe wrapper and review its HWND ownership/lifetime, account identity binding, cancellation, version support, license, and source before implementation. If no acceptable wrapper exists, keep Windows authentication unavailable and fail closed.

macOS must use a reviewed safe LocalAuthentication binding; Linux must use a reviewed interactive desktop-agent path and reject headless sessions. On every host, bind the verified OS account to a registered `LocalOperatorId`, and keep OS user verification separate from exact-plan human consent. The trusted confirmation surface must be app-owned and reject on Cancel, close, Escape, timeout, provider error, account/session loss, or plan/device drift. `whoami`, process identity, Secret Service unlock, CLI password prompts, `sudo`, and MCP/agent booleans are not authentication or consent.

No production adapter is implemented. `HostTrustCapabilities::is_gate_b_ready()` must remain false until host-specific acceptance evidence and independent review pass.

### Gate C — Durable approval, key storage, and audit

Implementation work:

1. Define SQLite schema and migrations for sessions, approvals, challenge consumption, source state, revocations, audit records, and execution journals.
2. Protect database integrity with a key held in the OS key store; do not store raw keys in SQLite or config files.
3. Use transactions for approval creation, challenge consumption, invalidation, revocation, and journal transitions.
4. Define crash recovery, corruption handling, schema downgrade policy, retention, export, backup, and restore.
5. Add tamper detection for security-relevant audit records (for example, a keyed hash chain with sequence numbers and explicit key-rotation handling).
6. Ensure multi-process access is serialized or safely rejected; avoid two simultaneous executors acting on the same device.
7. Test abrupt process termination at every state transition, locked/unavailable key store, database corruption, restore from backup, expired records, and concurrent approval attempts.

Acceptance:

- Restart does not restore consumed challenges or revoked approvals.
- Database edits cannot silently turn an unapproved plan into an approved one.
- Failure to unlock keys or validate integrity blocks all mutations.
- The audit log records who approved what, when, on which device, which source/plan digest was used, and the result, while minimizing sensitive data.
- Retention never silently removes active or legally/audit-relevant records.

### Gate D — Live package identity and pre-execution revalidation

Merged PR #85 provides the first read-only observation slice:
- [ ] Validate parser fixtures for both current `appId` and legacy `userId` forms, foreground-user selection, package-block ambiguity, and OEM output variants.
- [ ] Validate ADB collection with a fake executable/backend and verify timeout, output bound, path mismatch, split mismatch, and cleanup failure cases.
- [ ] Validate extracted APK package/version with `aapt` and every split signer with `apksigner`; test missing/duplicate/changed signer fingerprints.
- [ ] Run emulator acceptance across the minimum supported API 30 baseline and supported newer Android releases.
- [ ] Integrate fresh Gate D identity collection into a future executor immediately before every bounded batch, only after Gates A–C and Gate B are accepted.

The current branch does not provide atomic package-manager snapshots. It re-reads current user, package metadata, and APK paths after extraction to bound the observation interval. It is merged but has no emulator acceptance evidence; no real device/emulator was accessed. Gate D is still incomplete and no device mutation is authorized.


### Gate E — Bounded executor, verification, and recovery

Only begin after Gates A–D are accepted.

Implementation work:

1. Introduce a narrow typed operation enum. Never accept arbitrary shell strings, command fragments, or knowledge-pack instructions.
2. Add a dedicated mutation adapter separate from the current read-only ADB client. Keep argument construction structured and allow-listed.
3. Require explicit device serial/transport targeting and reject multiple/ambiguous devices.
4. Enforce per-operation timeout, cancellation, bounded batch size, stop-on-first-error, and no blind retry of non-idempotent operations.
5. Persist an intent journal entry before mutation; record command outcome and post-action observation transactionally.
6. Revalidate all Gate D conditions immediately before every operation/batch.
7. Verify actual device state after each action. A successful process exit code alone is not proof of success.
8. Provide only a supported inverse operation when the current state still satisfies rollback prerequisites.
9. Make recovery idempotent and resumable after process crash. If state is ambiguous, stop and ask for manual review.
10. Explicitly state that re-enabling a package does not restore lost app data, app sessions, or service state.

Acceptance:

- Every mutation has a prior valid approval, fresh revalidation, and durable journal intent.
- Unexpected output, timeout, disconnect, state drift, failed verification, or audit-store failure stops further work.
- A crash at any point can be reconciled without guessing whether an operation happened.
- Rollback is attempted only when its preconditions are freshly verified.
- The default behavior is fail-closed; there is no unattended cleanup mode.

---

## 4. Test and validation plan

Before any real-device mutation is considered:

- [ ] Unit tests for all parsers, policy gates, signature/revocation logic, persistence transitions, and operation argument builders.
- [ ] Property/fuzz tests for signed manifests, imported knowledge packs, ADB output parsers, and persisted record decoding.
- [ ] Integration tests using fake providers and a fake ADB backend. Test doubles must be clearly test-only and impossible to select in production builds.
- [ ] Emulator tests across the minimum and maximum supported Android API levels.
- [ ] Failure injection for timeouts, disconnects, process crashes, disk-full, locked key store, database corruption, and partial command execution.
- [ ] Manual test protocol using a dedicated spare phone with no important user data, after emulator acceptance.
- [ ] A reviewed threat model and explicit residual-risk list before enabling the first mutation feature.

The project owner should run local checks on the development machine before merging each implementation PR:

```powershell
cargo fmt --all -- --check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
```

Run platform-specific tests on each supported OS. These checks are local instructions; this project does not require adding GitHub Actions or paid CI workflows.

---

## 5. Information to provide to resume implementation

Please reply with decisions only—never secrets. The recommended defaults are shown below.

| Topic | Recommended default | Owner decision |
|---|---|---|
| Host OS | Windows 10/11, Linux desktop, macOS | Confirm or list changes |
| Headless Linux | No mutation support initially | Confirm or change |
| Authentication | OS-native user verification; fail closed if unavailable | Confirm or change |
| Fresh authentication window | 5 minutes | Confirm or change |
| Human confirmation | Local trusted app-owned window, outside MCP/agent control | Confirm or change |
| Durable store | SQLite + OS key store | Confirm or change |
| Linux key store unavailable | Read-only mode only | Confirm or change |
| Audit retention | 180 days, configurable | Confirm or change |
| Knowledge signing | Ed25519, offline root, delegated release key | Confirm or change |
| Maintainers | Single trusted publisher initially | Confirm or change |
| Community packs | Never auto-activate; explicit review and activation | Confirm or change |
| Initial mutation | Disable/enable one eligible user package only | Confirm or change |
| First validation target | Android emulator, then spare test phone | Confirm or change |

After these decisions, implementation should proceed in separate reviewable PRs in this order:

1. Signed manifest verifier, pinned keys, rotation, and revocation.
2. Production authentication and trusted human-confirmation adapters.
3. Durable storage, OS key protection, audit integrity, and crash recovery.
4. Package version/signer inspection and per-batch revalidation.
5. Typed bounded executor, verification, journal, and rollback.
6. Only after these pass: consider enabling mutation in a controlled release.

Do not merge a later-stage PR merely because it compiles. Each gate requires its stated security acceptance tests and review evidence.

## 6. Owner safety responsibilities

- Keep private signing keys and recovery material offline and backed up securely.
- Review and approve public-key fingerprints before they are pinned into a release.
- Never paste private keys, passwords, PINs, recovery codes, or personal device identifiers into project discussions.
- Maintain at least one dedicated test device and a current personal backup before any future real-device mutation test.
- Review every PR that adds a mutation capability; the project owner remains responsible for choosing when a release is allowed to touch personal devices.

## References

- Project safety model: [SAFETY_MODEL.md](SAFETY_MODEL.md)
- Authentication and confirmation boundary: [TRUST_BOUNDARIES.md](TRUST_BOUNDARIES.md)
- Knowledge source policy: [KNOWLEDGE_SOURCES.md](KNOWLEDGE_SOURCES.md)
- Implementation status: [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md)
- Roadmap: [ROADMAP.md](ROADMAP.md)
- Android Debug Bridge: https://developer.android.com/tools/adb
- AOSP build/device references: https://source.android.com/docs/setup/reference/build-numbers
- F-Droid signed repository API guidance: https://f-droid.org/docs/All_our_APIs/
- F-Droid signing process: https://f-droid.org/docs/Signing_Process/


### Repository refresh coordination
- [x] Persisted freshness checkpoints exposed read-only to the application layer.
- [x] Deterministic six-hour refresh lead window for signed revocation snapshots and repository indexes.
- [x] Refresh revocations before indexes; fail the refresh operation on either failure and keep activation blocked.
- [x] Apply root rotations before revocation snapshots and the signed repository index on each coordinator invocation.
- [x] Provide explicit CLI and MCP entrypoints with operator-supplied repository configuration; ordinary startup remains offline.
- [x] Add a per-user platform default trust database path and restrictive Unix permissions for the app-managed directory/file; reject symlink database targets/parent directories. Custom parent permissions are not changed. Windows uses APPDATA inherited ACLs, not programmatically verified.
- [x] Add opt-in, fail-closed MCP startup refresh (CLEANYOURPHONE_REFRESH_ON_STARTUP=1); CLI remains explicit. No background or OS resume scheduler.
- [x] Persist independent retry state and capped exponential backoff; return an explicit fail-closed deferral while a retry is not yet due.
- [x] Define and implement continuity-preserving root rotation with an ordered signed statement log and production-open lineage replay.
- [x] Distribute continuity-preserving signed root-rotation statements through the bounded HTTPS repository client.
- [x] Adopt a manual lost-root policy: preserve old trust state and recover only through a separately reviewed application release with a newly pinned root; no unsigned reset or remote replacement. Automated recovery and a separately authenticated root-bundle channel remain unimplemented.

## Offline knowledge authoring tool boundary (PR #89 slice)

The local `knowledge-pack validate` and `knowledge-pack digest` commands are data-processing utilities only. They read a user-selected UTF-8 JSON file with a 16 MiB bound, validate against the existing schema, and compute SHA-256 over exact bytes. Validation output is explicitly `schema_valid_untrusted`.

These commands do not verify signatures, refresh revocation state, register sources, create reviewer decisions, activate packs, or grant any cleanup eligibility. They do not invoke ADB or execute content. The broader authoring batch remains incomplete until deterministic build/export, protected offline signing, source/review integration, and evidence/contributor workflows are implemented and independently reviewed.


## PR #84 — isolated durable approval storage slice

The proposed SQLite schema v1 stores bounded session context, opaque approval JSON, approval invalidation state, and unique challenge-consumption records. Session revocation and invalidation of its outstanding stored approvals are performed in one transaction. Challenge consumption is transactionally unique and must match the challenge ID bound into the stored approval record. This is a storage invariant, not proof that a trusted provider issued the challenge.

Approval snapshots are always `unverified`; no API in this slice converts a stored row into a trusted grant. The existing process-local approval/session services are not wired to SQLite. OS-key protection, authenticated integrity, secure path/ACL policy, backup/restore, and crash-recovery acceptance remain Gate C requirements. No device mutation is enabled. The new tests were authored but have not been run locally by the implementation agent; the PR Windows workflow must provide validation evidence.
### Batch #85 — OS-protected integrity and authenticated audit (merged PR #84; partial)

- [ ] Review the native keyring integration and ensure each supported build selects a real platform credential store rather than the mock backend.
- [ ] Refresh and commit Cargo.lock with the new keyring/zeroize dependency graph.
- [ ] Run the pinned formatter, all-target workspace tests, and strict Clippy on the final commit.
- [ ] Verify database file/parent ACL handling and symlink/race behavior on supported platforms. PR-96d hardens protected durable-store DB open: rejects symlink parent/target paths, creates new DB file with Unix 0600 before open, and rechecks/chmods existing Unix DB files. Step-3 Gate C slice adds best-effort Windows checks on the protected DB path (rejects symlink/non-regular/reparse-point files during open and restore-copy write path) plus a Windows-only host test; this is NOT DACL/ACL application/verification and does NOT claim Unix 0600 equivalence. Windows ACL verification/hardening and broader platform evidence remain missing.
- [ ] Add a protected external audit-head checkpoint so suffix truncation is detectable and crash recovery is deterministic. PR #95 adds a host-credential-store checkpoint for protected stores and fails closed on missing/mismatch (detects suffix truncation). PR-96a advances checkpoint only when it matches a verified prefix and the retained tail verifies under the OS key (crash-window reconciliation); mismatched/non-prefix checkpoints still fail closed. Still missing independent/remote anchoring, authenticated backup/restore, Windows ACL/path hardening, and key rotation/recovery.
- [ ] Authenticate session and approval rows on write and read before considering their payloads trusted.
- [ ] Implement authenticated backup/restore and key rotation/recovery before Gate C can pass. PR #97 manifest/verify/preflight baseline is merged (#97/#98/#100/#101/#102/#103/#104/#105/#106): read-only export/verification/inspection, verified restore-copy to a NEW destination (no swap/import), and restore planning/preflight/package-plan only. PR-97 (merged) adds host-only reopen/tamper/truncation fail-closed evidence on temp DB files. Challenge-row hardening slice (schema v4): consumed_challenge rows carry payload MACs bound to challenge/approval/session/operator/plan/time; protected verify and authenticated candidate inspection fail closed on missing/tampered/orphaned challenge MAC rows (no silent backfill, no trust escalation). Existing protected DBs with legacy consumed_challenge rows lacking MACs fail closed after upgrade (no automatic trust migration). Key-rotation/recovery policy+checks slice: read-only status report compares DB key-fingerprint metadata vs host credential key presence/fingerprint; no secret export, no key rotation, no automatic key creation/replacement/recovery, no active-store import/swap, no trust escalation. Guarded restore-apply design/fail-closed gate slice: explicit operator action + backup-before-swap evidence + rollback evidence + no silent swap + no trust escalation required; active-store import/swap intentionally NOT implemented (fail-closed, no trust escalation). Still missing: actual authenticated import/apply execution/wiring for the active store; actual key rotation/recovery execution/wiring; Windows ACL verification/hardening evidence; OS-keyring external-checkpoint verification path / independent audit anchor; post-restart trust remains fail-closed (no durable rows trusted for authorization).

PR #84 is merged, but none of these unchecked acceptance items is complete merely because the keyring and audit-chain primitives exist. The implementation does not authorize device operations.


## Post-merge status — 2026-12-03

- PR #84: OS credential-store key and HMAC audit-chain primitives are merged. The audit chain has no independently protected external head, so suffix truncation remains undetectable. Session, approval and consumed-challenge rows are not individually MAC-authenticated.
- PR #85: live package identity observation and preflight drift rejection are merged. Parser/fake-backend and supported emulator acceptance remain required before Gate D can pass.
- PR #86: deterministic knowledge export and offline signed inspection are merged. The standalone verifier explicitly reports `rollback_unchecked`; no persistent high-water mark is available there, and successful verification never activates content.
- PR #87: caller-fed read-only GPUI views are merged. They do not connect to scan orchestration, native authentication, confirmation decisions or execution.
- PR #88: native authentication platform constraints are documented; no production adapter exists. Keep `HostTrustCapabilities::is_gate_b_ready()` false.
- At the last GitHub Actions inspection, the main run for commit `33c36ff6be901cb6dfe5ca8cbfed54247f9f0c5a` was still `in_progress`; formatting and strict Clippy were marked failed while workspace tests were still running. Re-check the final conclusion before describing the current main as validated.

No device mutation may be implemented or enabled until Gates A–D are complete and independently reviewed.
