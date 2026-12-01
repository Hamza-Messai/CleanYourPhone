# Remaining Work and Execution Batches

**Baseline:** `main` after PR #67; explicit CLI/MCP refresh hosts are in progress  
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
| 1. Trust bootstrap and repository lifecycle | #59–#68 | Safe public-root provisioning, pinned fingerprints, key lifecycle, repository freshness policy, durable ETag/cache binding, ordered trust refresh, explicit CLI/MCP refresh hosts | Root trust and repository cache/revalidation tests pass; no automatic activation |
| 2. Knowledge review and activation | #69 | Explicit review workflow, source/pack lifecycle, activation/deactivation, rollback to prior reviewed version, community-source boundaries | Only independently verified and explicitly reviewed packs can become active |
| 3. Production authentication and trusted confirmation | #70 | Native host authentication, app-owned confirmation surface, nonce-bound challenges, single-use consumption, cancellation/failure handling | Gate B acceptance criteria pass on supported hosts |
| 4. Durable approvals and sessions | #71 | SQLite sessions/approvals/challenge consumption, transactional invalidation, crash-safe state transitions | Restart/replay/concurrency tests pass; agent input cannot mint trust |
| 5. OS key store, database integrity and backup | #72 | Windows DPAPI/Credential Manager, macOS Keychain, Linux Secret Service; protected paths/ACLs; keyed audit chain; authenticated backup/restore and retention | Gate C acceptance criteria pass on each supported host; fail closed if key store unavailable |
| 6. Live package identity and revalidation | #73 | Installed version/version code, APK paths, signer digest, enabled state, user identity; fresh per-batch revalidation | Gate D acceptance criteria pass using fake backend and emulator fixtures |
| 7. Typed bounded mutation adapter | #74 | Separate mutation adapter; narrowly allow-listed disable/enable for one eligible user package; strict target, timeout, cancellation and batch bounds | Gate E preconditions pass; no arbitrary shell or unattended execution |
| 8. Execution journal, verification and recovery | #75 | Durable intent/outcome journal, before/after observations, post-action verification, supported inverse operations, crash recovery | Failure-injection and recovery acceptance tests pass; ambiguous state stops for review |
| 9. Knowledge authoring and community tooling | #76 | Local pack validation/build/sign tools, source registry, review metadata, OEM/ROM evidence expansion and contributor workflow | Data-only community packs remain unable to execute commands or override policy |
| 10. GUI foundation and shared workflows | #77 | Cross-platform GUI shell, device dashboard, scan/report/plan views, trusted confirmation integration, operation history | GUI uses the same Rust application/security services; no parallel policy implementation |
| 11. Release readiness | #78 | Cross-platform tests, fuzz/property tests, emulator matrix, packaging, signing, checksums, changelog, user/developer docs and threat-model review | Release checklist complete; owner explicitly authorizes release |

Batch scopes may be split if implementation size or security review warrants it. They may be combined only when dependency boundaries and acceptance criteria remain independently reviewable.

**Batch 1 split note:** PR #59 pins production root material and adds the explicit trust-store bootstrap entrypoint; PR #60 adds durable conditional-response cache binding; PR #61 hardens production bootstrap against legacy or substituted trust databases; PR #62 adds deterministic signed-metadata refresh coordination; PR #63 adds durable, fail-closed retry/backoff state; PR #64 adds signed root-key rotation and replay-verified root lineage; PR #65 adds bounded HTTPS distribution and ordered application of signed root-rotation statements; PR #66 makes exact rotation-feed replays idempotent while rejecting conflicting records; PR #67 makes the shared refresh coordinator apply root rotations before revocations and the repository index; PR #68 adds explicit CLI and MCP refresh entrypoints using operator-supplied production configuration. Batch 1 remains open until protected platform storage, a reviewed lost-root recovery policy, and a deliberate startup/resume policy are implemented. The HTTPS endpoint only distributes continuity-preserving signed rotations; it is not a lost-root recovery channel. Batch 2 must not begin until Batch 1 is explicitly closed.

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
