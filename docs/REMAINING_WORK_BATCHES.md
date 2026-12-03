# Remaining Work and Execution Batches

**Baseline:** `main` after merged PR #80 (Windows CI enabled); PR #81 repairs the latest Windows CI/local validation findings. Native authentication and trusted confirmation remain gated behind a clean validation result.  
**Status:** Approved execution plan; batches are planned, not implemented until their PRs are merged.  
**Planning rule:** PR numbers below are indicative sequence labels, not pre-created pull requests.

This document is the canonical ordered plan for work remaining after the signed repository-index foundation. It groups related work into reviewable batches while preserving security dependencies. A later batch must not bypass an unmet prerequisite gate.

## Current baseline

Implemented foundations include read-only ADB discovery and inspection, local APK analysis, explainable cleanup proposals, CLI/MCP read-only interfaces, conservative device/package knowledge, Ed25519 signed-pack verification, SQLite trust state, signed revocation and repository-index anti-rollback, bounded HTTPS retrieval, and process-local trusted-approval/preflight foundations.

The project is **not authorized or ready to mutate Android devices**. Production authentication and human confirmation, durable approval/session state, OS key protection, live package signer/version revalidation, and a bounded mutation executor are not yet complete.

## Execution batches

| Batch | Planned PR | Scope | Completion gate |
|---|---:|---|---|
| 0. Documentation baseline | #58 | Reconcile roadmap/status/security docs; publish this plan; enforce Markdown synchronization | All status claims agree with merged code and docs policy is present |
| 1. Trust bootstrap and repository lifecycle | #59–#69 | Safe public-root provisioning, pinned fingerprints, key lifecycle, repository freshness policy, durable ETag/cache binding, ordered trust refresh, explicit CLI/MCP refresh hosts, protected default storage, root-loss policy, opt-in MCP startup refresh | Production refresh remains explicit/opt-in; unsafe or stale trust fails closed; no activation |
| 2. Knowledge review and activation | #70 | Explicit review workflow, source/pack lifecycle, activation/deactivation, rollback to prior reviewed version, community-source boundaries | Only independently verified and explicitly reviewed packs can become active |
| 3. Production authentication and trusted confirmation | #71, #73–#83 | #71: nonce binding (merged). #73: exact-plan presentation/cancellation (merged). #74: host capability report and fail-closed defaults (merged). #75: platform integration specification (merged). #76: GPUI desktop shell and read-only review surface (merged). #77: workspace formatting and committed lockfile. #78: first build and Clippy corrections (merged). #79: validation repair follow-up (merged, but the subsequent local run still failed). #80: Windows GitHub Actions validation workflow (merged). #81: repair CI formatting, compile, test, and Clippy blockers. #82: native host authentication. #83: trusted confirmation integration and Gate B wiring | Gate B acceptance criteria pass on supported hosts; unsupported hosts fail closed |
| 4. Durable approvals and sessions | #84 | SQLite sessions/approvals/challenge consumption, transactional invalidation, crash-safe state transitions | Restart/replay/concurrency tests pass; agent input cannot mint trust |
| 5. OS key store, database integrity and backup | #85 | Windows DPAPI/Credential Manager, macOS Keychain, Linux Secret Service; protected paths/ACLs; keyed audit chain; authenticated backup/restore and retention | Gate C acceptance criteria pass on each supported host; fail closed if key store unavailable |
| 6. Live package identity and revalidation | #86 | Installed version/version code, APK paths, signer digest, enabled state, user identity; fresh per-batch revalidation | Gate D acceptance criteria pass using fake backend and emulator fixtures |
| 7. Typed bounded mutation adapter | #87 | Separate mutation adapter; narrowly allow-listed disable/enable for one eligible user package; strict target, timeout, cancellation and batch bounds | Gate E preconditions pass; no arbitrary shell or unattended execution |
| 8. Execution journal, verification and recovery | #88 | Durable intent/outcome journal, before/after observations, post-action verification, supported inverse operations, crash recovery | Failure-injection and recovery acceptance tests pass; ambiguous state stops for review |
| 9. Knowledge authoring and community tooling | #89 | Local pack validation/build/sign tools, source registry, review metadata, OEM/ROM evidence expansion and contributor workflow | Data-only community packs remain unable to execute commands or override policy |
| 10. GUI foundation and shared workflows | #90 | Cross-platform GUI shell, device dashboard, scan/report/plan views, trusted confirmation integration, operation history | GUI uses the same Rust application/security services; no parallel policy implementation |
| 11. Release readiness | #91 | Cross-platform tests, fuzz/property tests, emulator matrix, packaging, signing, checksums, changelog, user/developer docs and threat-model review | Release checklist complete; owner explicitly authorizes release |

Batch scopes may be split if implementation size or security review warrants it. They may be combined only when dependency boundaries and acceptance criteria remain independently reviewable.

## Owner-approved execution order adjustment (2026-12-02)

The owner approved deferring native host authentication (#82) until independent foundations are completed. Trusted confirmation (#83) depends on #82 and is deferred with it. The safe interim order is:

1. #84 durable session/approval/challenge storage as an isolated storage foundation; no production approval wiring or caller-minted trust.
2. #85 OS key protection, database integrity, audit and backup foundation after #84; key-store failure remains fail-closed.
3. #86 live package identity observation/revalidation, using fake backend and fixtures only.
4. #89 knowledge authoring/community tooling, independent of Gate B.
5. Read-only portions of #90 GUI workflows; trusted confirmation and operation history that depend on Gate B remain deferred.
6. Return to #82, then #83, and complete Gate B acceptance.
7. Only then proceed with #87/#88 execution and recovery; #91 remains last.

This reordering does not waive any gate. #84–#86 must not mint identity or human consent, #89 data cannot execute or override policy, and no mutation path may be enabled before Gates A–D pass review.

### #89 split

The initial #89 PR implements the offline schema validator and exact-byte digest CLI plus the contributor authoring boundary. It is a reviewable first slice, not completion of #89. Protected signing, deterministic build/export, source/review workflow integration, OEM/ROM evidence expansion and contributor automation remain follow-up work.

**Batch 1 split note:** PRs #59–#68 implement pinned production root provisioning, durable repository metadata/cache binding, root rotation and lineage, bounded HTTPS refresh, retry/backoff, ordered metadata refresh, and explicit CLI/MCP refresh entrypoints. PR #69 completes this batch with a per-user default trust database location, restrictive Unix directory/file permissions and symlink rejection, an explicit root-loss recovery policy, and opt-in fail-closed MCP startup refresh. The HTTPS rotation endpoint remains continuity-preserving only; lost-root recovery requires a separately reviewed application release with a newly pinned root. Windows uses the user's APPDATA directory and inherited ACLs; this code does not verify or rewrite Windows ACLs. OS key-store integration, authenticated backup, tamper-evident audit, and approval/session storage remain later Batch 7 work. PR #69 is merged. PR #70 is merged and implements Batch 2 lifecycle APIs; the CLI/MCP user workflow remains intentionally unavailable until a trusted review surface is designed. Batch 3 is split: PR #71 (merged) hardens nonce-bound evidence; PR #73 (merged) adds the exact-plan confirmation view and explicit cancellation contract. PR #74 (merged) introduces compile-time host identification and safe default providers that reject trust operations until native implementations exist. PR #75 documents the Windows/macOS/Linux integration requirements. PR #76 (merged) adds the GPUI desktop shell and read-only exact-plan review UI. PR #77 adds workspace formatting and the committed Cargo.lock; PR #78 addresses compile and Clippy findings from the first local validation run. PR #79 is merged but did not result in a passing local validation run. PR #80 adds the Windows CI workflow; PR #81 repairs its findings and the latest local report. The remaining security work is PR #82 native authentication and PR #83 trusted confirmation integration/Gate B wiring. None of these planning steps marks Gate B complete until host-specific acceptance evidence passes. PR #72 was closed without merge and did not change main; it was a duplicate knowledge-lifecycle attempt, already implemented by merged PR #70. Gate B remains incomplete.

## Validation prerequisite after PR #80

PR #80 enables Windows CI for `cargo fmt --all -- --check`, `cargo test --workspace --all-targets`, and `cargo clippy --workspace --all-targets -- -D warnings`. Its initial run exposed Windows checkout newline conversion and rustfmt-version drift before reaching the build. PR #81 pins Rust 1.100.0, enforces LF for source/project text files, repairs the remaining compile/test/lint findings, and synchronizes the lockfile. Native host authentication must not begin until CI passes and the full local sequence (including desktop/workspace checks) passes on the same reviewed commit.

## Security gates and hard dependencies

- **Gate A — Signed knowledge:** cryptographic verification, pinned root trust, key rotation/revocation, freshness and anti-rollback, repository retrieval integrity, and explicit reviewed activation.
- **Gate B — Trusted human identity and confirmation:** host-native authentication and a confirmation surface outside CLI/MCP/agent control.
- **Gate C — Durable trust state:** persistent sessions, approvals, one-time challenge consumption, OS-protected integrity keys, tamper-evident audit, backup/restore and crash recovery.
- **Gate D — Live target identity:** current device/build/user and package version/signer/state observations, repeated immediately before each batch.
- **Gate E — Bounded execution and recovery:** typed operations only, explicit approval, durable intent journal, post-action verification and safe supported rollback.

**No mutation implementation may be enabled before Gates A–D are complete and reviewed.** The executor must fail closed if authentication, confirmation, storage integrity, audit append, target identity, preconditions, or post-action verification fail.

## Explicit first-release limits

- No root, bootloader, system partition, firmware, factory reset, or app-data deletion.
- Initial mutation scope is limited to disabling and re-enabling one eligible user package, subject to policy and fresh evidence.
- Re-enabling an app does not restore app data, sessions, or service state.
- No arbitrary shell, downloaded commands, executable knowledge packs, or unattended cleanup.
- Emulator-first validation, followed by a dedicated spare test phone only after all gates and owner review.

## Documentation synchronization policy

Documentation is part of implementation completion, not follow-up cleanup.

1. Any code change affecting behavior, public APIs, CLI/MCP tools, data schemas, security boundaries, dependencies, supported platforms, or user workflows must review the relevant Markdown files in the same PR.
2. Update `docs/IMPLEMENTATION_STATUS.md` whenever implementation state changes. It is the canonical record of what exists and what remains.
3. Update `docs/ROADMAP.md` when a phase/batch is completed, split, reordered, or re-scoped. It is the canonical forward plan.
4. Update `docs/SECURITY_READINESS_CHECKLIST.md` when a security control, gate, acceptance criterion, or residual risk changes.
5. Update domain documents (for example repository, trust-store, ADB, APK, CLI/MCP, backup/recovery docs) when their contracts or limitations change.
6. Update `README.md` and `README.ar.md` when installation, commands, supported capabilities, limitations, or user-facing workflows change.
7. Update `AGENTS.md` when repository-wide engineering, safety, validation, or documentation rules change.
8. Never mark a capability complete because its types or interfaces exist. Require implementation and its stated acceptance evidence.
9. Avoid conflicting duplicated status. Link to the canonical status/roadmap rather than maintaining competing progress tables.
10. Every PR must include a **Documentation sync** section listing updated files, or explaining why no documentation change is required.
11. Documentation must accurately state tests that were run and not run. Do not claim compilation, tests, Clippy, emulator, or device validation without evidence.
12. Keep English technical documentation canonical where that is the existing project convention; update Arabic user-facing documentation when user-visible behavior changes.

## PR completion checklist

- [ ] Scope matches one planned batch and its prerequisites are met.
- [ ] Security boundary and failure behavior are documented.
- [ ] Tests cover success, malformed input, replay, stale state, failure and recovery as applicable.
- [ ] No real Android device is accessed during code authoring.
- [ ] No CI/GitHub Actions workflow is added unless separately approved.
- [ ] Relevant Markdown is updated in the same PR.
- [ ] Validation claims are precise; unavailable local checks are explicitly listed.
- [ ] No PR is merged by the implementation agent.


## #85 implementation slice — OS-protected key and authenticated audit foundation

The current review branch provisions a per-database random integrity key in the native credential store (Windows Credential Manager, macOS Keychain, Linux Secret Service), binds its fingerprint to the SQLite database, and appends a bounded HMAC-SHA-256 audit chain. Provisioning is serialized by an SQLite IMMEDIATE transaction. Missing or mismatched OS credentials fail closed. This does not yet authenticate stored approval/session payloads, protect the audit head from suffix truncation, encrypt the database, implement authenticated backup/restore, or complete Gate C.

## #84 implementation slice — SQLite durable storage

A new branch proposes the first isolated SQLite persistence layer for session context, approval payload snapshots, approval invalidation, and one-time confirmation-challenge consumption. Session and approval rows have configurable non-zero bounds; rows are not silently evicted. Session revocation and invalidation of its unverified approval rows are transactional. Stored approval payloads remain marked `unverified`, and the existing in-memory services are not wired to this storage.

This slice does not provide OS-key protection, authenticated database integrity, backup/restore, secure cross-platform path/ACL handling, production trusted approval wiring, or mutation authorization. Those remain Gate C requirements. Validation tests were added but have not been run locally; the Windows PR workflow is required before review/merge.