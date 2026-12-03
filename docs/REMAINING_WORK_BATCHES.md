# Remaining Work and Execution Batches

**Baseline:** `main` after PR #90 merge commit `24c98dc` (2026-12-03). PR #82 is Batch #89 CLI slice; PR #83 is Batch #84 SQLite storage; PR #84 is Batch #85 OS-key/audit; PR #85 is Batch #86 live identity; PR #86 is Batch #89 deterministic export/offline verification; PR #87 is Batch #90 read-only GPUI; PR #88 documents Gate B platform constraints; PR #89 reconciled docs; PR #90 recovered CI and wired protected durable-store integrity lifecycle audit events. Roadmap batch numbers are sequence labels, not GitHub PR numbers.  
**Status:** Approved execution plan; batches are planned, not implemented until their PRs are merged.  
**Planning rule:** PR numbers below are indicative sequence labels, not pre-created pull requests.

This document is the canonical ordered plan for work remaining after the signed repository-index foundation. It groups related work into reviewable batches while preserving security dependencies. A later batch must not bypass an unmet prerequisite gate.

## Current baseline

Implemented foundations include read-only ADB discovery and inspection, local APK analysis, explainable cleanup proposals, CLI/MCP read-only interfaces, conservative device/package knowledge, Ed25519 signed-pack verification, SQLite trust state, signed revocation and repository-index anti-rollback, bounded HTTPS retrieval, and process-local trusted-approval/preflight foundations.

The project is **not authorized or ready to mutate Android devices**. Native authentication and trusted human confirmation are not implemented; durable storage is isolated and untrusted; persisted session/approval row integrity, external audit anchoring, backup/restore and recovery remain incomplete; live package identity lacks emulator acceptance; and no bounded mutation executor exists.

## Execution batches

| Batch | Roadmap label | Scope | Completion gate |
|---|---:|---|---|
| 0. Documentation baseline | #58 | Reconcile roadmap/status/security docs; publish this plan; enforce Markdown synchronization | All status claims agree with merged code and docs policy is present |
| 1. Trust bootstrap and repository lifecycle | #59–#69 | Safe public-root provisioning, pinned fingerprints, key lifecycle, repository freshness policy, durable ETag/cache binding, ordered trust refresh, explicit CLI/MCP refresh hosts, protected default storage, root-loss policy, opt-in MCP startup refresh | Production refresh remains explicit/opt-in; unsafe or stale trust fails closed; no activation |
| 2. Knowledge review and activation | #70 | Explicit review workflow, source/pack lifecycle, activation/deactivation, rollback to prior reviewed version, community-source boundaries | Only independently verified and explicitly reviewed packs can become active |
| 3. Production authentication and trusted confirmation | Batch #82–#83 | PR #88 documents platform constraints and fail-closed requirements; no native adapter, OS-account mapping, trusted Confirm/Cancel surface, or coordinator integration exists. | Gate B acceptance criteria pass on supported hosts; unsupported hosts fail closed |
| 4. Durable approvals and sessions | Batch #84 | Isolated SQLite session/approval/challenge storage merged in PR #83; snapshots remain unverified and production services remain unwired | Restart/replay/concurrency tests pass; agent input cannot mint trust |
| 5. OS key store, database integrity and backup | Batch #85 | OS keyring-backed integrity key and HMAC audit-chain foundation merged in PR #84; still requires session/approval/challenge row authentication, external audit-head checkpoint, ACL/path protection, authenticated backup/restore and recovery | Gate C acceptance criteria pass on each supported host; fail closed if key store unavailable |
| 6. Live package identity and revalidation | Batch #86 | Read-only version/app ID/user state/APK path/signer observation and preflight drift rejection merged in PR #85; no emulator/device acceptance yet | Gate D acceptance matrix passes on fake fixtures and supported emulators; per-batch executor integration remains deferred until Gate B/C acceptance |
| 7. Typed bounded mutation adapter | #87 | Separate mutation adapter; narrowly allow-listed disable/enable for one eligible user package; strict target, timeout, cancellation and batch bounds | Gate E preconditions pass; no arbitrary shell or unattended execution |
| 8. Execution journal, verification and recovery | #88 | Durable intent/outcome journal, before/after observations, post-action verification, supported inverse operations, crash recovery | Failure-injection and recovery acceptance tests pass; ambiguous state stops for review |
| 9. Knowledge authoring and community tooling | Batch #89 | PR #82 adds `validate`/`digest`; PR #86 adds deterministic export and offline signed inspection. Protected offline signing, persisted anti-rollback, source/review workflow integration, OEM/ROM evidence expansion and contributor automation remain | Data-only community packs remain unable to execute commands or override policy |
| 10. GUI foundation and shared workflows | #90 | Caller-fed read-only GPUI device dashboard, package findings/identity, and cleanup proposal renderers merged in PR #87; orchestration, localization/accessibility, trusted confirmation and history remain incomplete | GUI uses shared Rust application/security services; no parallel policy implementation |
| 11. Release readiness | #91 | Cross-platform tests, fuzz/property tests, emulator matrix, packaging, signing, checksums, changelog, user/developer docs and threat-model review | Release checklist complete; owner explicitly authorizes release |

Batch scopes may be split if implementation size or security review warrants it. They may be combined only when dependency boundaries and acceptance criteria remain independently reviewable.

## Owner-approved execution order adjustment (2026-12-02)

The owner approved deferring native host authentication (roadmap Batch #82) until independent foundations are completed. Trusted confirmation (roadmap Batch #83) depends on Batch #82 and is deferred with it. These batch labels are not the actual GitHub PR numbers: actual PR #82 merged Batch #89's first slice and actual PR #83 merged Batch #84's first slice. The safe interim order is:

1. #84 durable session/approval/challenge storage as an isolated storage foundation; no production approval wiring or caller-minted trust.
2. #85 OS key protection, database integrity, audit and backup foundation after #84; key-store failure remains fail-closed.
3. #86 live package identity observation/revalidation, using fake backend and fixtures only.
4. #89 knowledge authoring/community tooling independent of Gate B; PRs #82 and #86 deliver validation/digest, deterministic export and offline verification, while signing and source/review integration remain.
5. Read-only portions of #90 GUI workflows; PR #87 delivers caller-fed views, while orchestration, localization/accessibility and history remain.
6. Return to roadmap #82 native authentication, then #83 trusted confirmation; PR #88 is documentation only and does not satisfy either gate.
7. Complete Gate C persisted-row integrity, audit anchoring, backup/recovery, and Gate D emulator acceptance. Only then may roadmap #87/#88 execution and recovery be designed; #91 remains last.

This reordering does not waive any gate. #84–#86 must not mint identity or human consent, #89 data cannot execute or override policy, and no mutation path may be enabled before Gates A–D pass review.

### Batch #89 split

Actual GitHub PR #82 implements the offline schema validator and exact-byte digest CLI. PR #86 adds deterministic build/export and offline signed inspection. These are still partial: protected offline signing, persisted anti-rollback for the standalone verifier, source/review workflow integration, OEM/ROM evidence expansion and contributor automation remain follow-up work.

**Batch 1 split note:** PRs #59–#68 implement pinned production root provisioning, durable repository metadata/cache binding, root rotation and lineage, bounded HTTPS refresh, retry/backoff, ordered metadata refresh, and explicit CLI/MCP refresh entrypoints. PR #69 completes this batch with a per-user default trust database location, restrictive Unix directory/file permissions and symlink rejection, an explicit root-loss recovery policy, and opt-in fail-closed MCP startup refresh. The HTTPS rotation endpoint remains continuity-preserving only; lost-root recovery requires a separately reviewed application release with a newly pinned root. Windows uses the user's APPDATA directory and inherited ACLs; this code does not verify or rewrite Windows ACLs. OS key-store integration, authenticated backup, tamper-evident audit, and approval/session storage remain later Batch 7 work. PR #69 is merged. PR #70 is merged and implements Batch 2 lifecycle APIs; the CLI/MCP user workflow remains intentionally unavailable until a trusted review surface is designed. Batch 3 is split: PR #71 (merged) hardens nonce-bound evidence; PR #73 (merged) adds the exact-plan confirmation view and explicit cancellation contract. PR #74 (merged) introduces compile-time host identification and safe default providers that reject trust operations until native implementations exist. PR #75 documents the Windows/macOS/Linux integration requirements. PR #76 (merged) adds the GPUI desktop shell and read-only exact-plan review UI. PR #77 adds workspace formatting and the committed Cargo.lock; PR #78 addresses compile and Clippy findings from the first local validation run. PR #79 is merged but did not result in a passing local validation run. PR #80 adds the Windows CI workflow; PR #81 repairs its findings and the latest local report. The remaining security work is PR #82 native authentication and PR #83 trusted confirmation integration/Gate B wiring. None of these planning steps marks Gate B complete until host-specific acceptance evidence passes. PR #72 was closed without merge and did not change main; it was a duplicate knowledge-lifecycle attempt, already implemented by merged PR #70. Gate B remains incomplete.

## Validation history and current owner-directed exception

PR #80 enables Windows CI for `cargo fmt --all -- --check`, `cargo test --workspace --all-targets`, and `cargo clippy --workspace --all-targets -- -D warnings`. Its initial run exposed Windows checkout newline conversion and rustfmt-version drift before reaching the build. PR #81 pins Rust 1.100.0, enforces LF for source/project text files, repairs the remaining compile/test/lint findings, and synchronizes the lockfile. The owner explicitly requested continuing GitHub-only authoring without local or CI validation, accepting that formatting/build/test/lint gaps will be handled later. Any unvalidated Rust changes must remain clearly labelled and must not be treated as release-ready. Native host authentication and trusted confirmation remain deferred until their security gates and host-specific acceptance evidence are reviewed.


## Batch #85 merged implementation slice — actual PR #84

PR #84 adds a per-database random integrity key in the host credential store (Windows Credential Manager, macOS Keychain, Linux Secret Service), stores only a non-secret SHA-256 fingerprint in SQLite, serializes first-time provisioning under an IMMEDIATE transaction, and adds a bounded HMAC-SHA-256 chain for local audit records. Unsupported host OSes fail at compile time instead of silently using a mock key store. Existing approval/session payloads remain unverified; the audit chain has no external head anchor and therefore does not detect suffix truncation. No backup, encryption-at-rest, ACL validation, key recovery, production service wiring, or device mutation is included. No formatting, build, test, Clippy, or CI validation was run for this branch.

## Batch #86 merged implementation slice — actual PR #85

PR #85 adds a live package identity model and read-only ADB observation. It reads the foreground Android user, package version/app ID and per-user installed/enabled/hidden/suspended state, APK code path and all base/split APK paths. Every extracted split is checked with local `aapt` for package/version and with local `apksigner` for the signer SHA-256 set; all split signer sets must agree. The implementation re-reads package metadata, user, and APK paths after extraction to reject observed in-flight changes. Preflight binds the complete identity and rejects missing identity or version/signer/path/user-state drift.

PR #85 is merged. Regression tests were added, but the current main Actions run has not reached a completed green conclusion; no emulator or real device was used. Gate D remains incomplete until the supported Android fixture/emulator matrix and later per-batch execution integration are reviewed. No mutation method or command is introduced.



### Batch #89 deterministic export slice — merged in PR #86

The current stacked branch adds `knowledge-pack build INPUT --output OUTPUT`. It validates through the existing parser, sorts order-insensitive records/collections, normalizes trust and evidence provenance to untrusted schema-valid values, emits stable pretty JSON with a final LF, and creates a new output file without overwriting an existing path. The result is unsigned and cannot be registered, reviewed, activated, or authorize actions. Tests are present but unrun. Protected offline signing and end-to-end source/review workflow remain future work.


### Batch #89 offline verification slice — merged in PR #86

The same Batch #89 branch now adds `knowledge-pack verify-signed`. It starts from the compiled production root, applies explicitly supplied signed root/release key rotations and key revocations, requires a fresh root-signed source-revocation snapshot, and verifies the exact payload digest and signed manifest binding. It intentionally has no trusted sequence high-water mark or monotonic clock checkpoint, so the result is labelled `rollback_unchecked`, `editorial_trust=unverified`, and `activated=false`. The verifier cannot register or activate packs. Tests are present but unrun.


## Batch #90 read-only desktop slice — merged in PR #87

PR #87 adds caller-fed GPUI components for device/build overview, package inventory/findings, live package identity, and non-executable cleanup proposal display. It adds no ADB client or UI action, cannot refresh state or mint trust evidence, and has no confirm/execute controls. Localization/accessibility/platform validation and trusted workflows remain incomplete.

## Native authentication / trusted confirmation architecture boundary — roadmap Batches #82–#83 (documented in PR #88)

The fail-closed host provider remains the only production provider. The detailed platform contract is in `docs/NATIVE_HOST_AUTHENTICATION.md`. Windows desktop UserConsentVerifier requires an app-owned HWND and the Rust interop binding is unsafe, while the workspace forbids unsafe code. Do not relax that lint or add an unreviewed FFI shim; select and review a safe native wrapper first. macOS and Linux also need safe platform bindings and stable OS-account-to-local-operator mapping. Authentication proves account-holder presence; separate app-owned exact-plan Confirm/Cancel is mandatory. No native provider or trusted confirmation decision path is implemented.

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


## Roadmap Batch #84 implementation slice — SQLite durable storage (actual GitHub PR #83)

A new branch proposes the first isolated SQLite persistence layer for session context, approval payload snapshots, approval invalidation, and one-time confirmation-challenge consumption. Session and approval rows have configurable non-zero bounds; rows are not silently evicted. Session revocation and invalidation of its unverified approval rows are transactional. Stored approval payloads remain marked `unverified`, and the existing in-memory services are not wired to this storage.

This slice does not provide OS-key protection, authenticated database integrity, backup/restore, secure cross-platform path/ACL handling, production trusted approval wiring, or mutation authorization. Those remain Gate C requirements. Validation tests were added but have not been run locally; the Windows PR workflow is required before review/merge.

## Current verified baseline after PR #90 — 2026-12-03

- `main` is at merge commit `24c98dc14481169c206d2db101eac120adb066a7` (PR #90). No open PRs were observed at verification time.
- PRs #84–#90 are merged: Batch #85 key/audit foundation; Batch #86 live package identity; Batch #89 deterministic export/offline signed inspection; Batch #90 read-only desktop views; Gate B architecture documentation; docs reconciliation; CI recovery with pinned Rust 1.100.0 toolchain/formatter and protected durable-store integrity lifecycle audit wiring.
- GitHub Actions run [47169699118](https://github.com/Hamza-Messai/CleanYourPhone/actions/runs/47169699118) for PR #90 head `5f69229` completed **success** on Windows: formatting pass, strict Clippy pass (`-D warnings`), workspace tests pass.
- Immediate safe work: finish Gate C persisted-row authentication/integrity/backup/recovery; add fake-backend/parser/emulator acceptance for Gate D; complete Gate A review/activation/anti-rollback evidence; continue Batch #89 knowledge authoring and Batch #90 read-only desktop orchestration. Native authentication and trusted confirmation require a reviewed safe Windows HWND/wrapper path and remain fail-closed. Do not start device mutation before Gates A–D are complete and independently reviewed.
