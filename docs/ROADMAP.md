# Roadmap

Each phase must produce testable deliverables. No phase silently expands the approved scope.

**Status update (2026-12-03):** main is at 24c98dc after PR #90 merge. Rust workspace validation run 47169699118 passed on Windows (formatting, strict clippy -D warnings, workspace tests). Gate A-D remain incomplete/unaccepted; no device mutation is enabled.

## Phase 0 — Specification and technical validation
- Finalize product, architecture, safety, CLI/MCP contracts, schemas, and contribution workflow.
- Verify ADB behavior on Android 11+ and supported host OSes.
- Prototype package inventory, permission observations, wireless pairing, and APK extraction limits.
- Review Rust dependencies, licensing, maintenance, and security.
**Exit:** reviewed specifications and validated technical decisions. No destructive operations.

## Phase 1 — Core Foundation
- Rust workspace and domain model.
- Host/ADB diagnostics, device discovery, and explicit session selection.
- Read-only package inventory.
- CLI read-only commands and structured output.
- MCP read-only tools backed by shared services.
- Core policy framework and audit events.
**Exit:** reliable read-only scans.

## Phase 2 — Device Intelligence (initial implementation merged)
- [x] Versioned local knowledge schema and bundled baseline.
- [x] Exact device/ROM profile matching with ambiguity handling and conservative rejection of conflicting supplied identity facts.
- [x] Reject duplicate profile IDs inside a knowledge pack; preserve ambiguity across independent packs.
- [x] Harden pack/source/version metadata, evidence identifiers and imported evidence provenance; reject duplicate/self-dependencies and malformed compatibility/service lists.
- [x] Validate resolver package queries and prevent unverified trust labels from influencing consistent-record ranking.
- [x] Package classifications, provenance, compatibility, confidence, and risk.
- [x] Dependency/service relationship signals.
- [x] Separate dependency-graph and service-topology completeness; unknown service coverage now blocks cleanup candidacy, and known service consumers protect their provider.
- [x] Explainable non-executable plan generation.
- [x] Expand exact Google Pixel model/codename coverage from the AOSP reference (32 device profiles, API floor 30; static snapshot, not a live update source).
- [ ] Expand and independently review OEM/ROM-specific device and package knowledge coverage.
- [ ] Complete maintainer-side offline validation and tests.
**Exit:** deterministic plans with clear evidence and unknown-safe behavior.

## Phase 3 — Privacy and APK Analysis
- [x] Read-only package permission inspection using bounded `dumpsys package` output.
- [x] Requested/grant-state parser with unknown-state preservation.
- [x] Local sensitivity/domain labels and CLI/MCP access.
- [x] Expanded built-in permission coverage for additional messaging, call-history, nearby-device, special-access, and background capabilities (rules remain explicitly non-exhaustive).
- [x] Read-only package-scoped AppOps inspection with unknown-mode preservation and CLI/MCP access.
- [x] Initial local APK manifest metadata: package/version, SDK indicators, requested permissions, launchable activity, and native ABI via bounded `aapt`.
- [x] Local APK signing-certificate verification and fingerprint extraction via bounded `apksigner`.
- [x] Local APK component inventory (activities, aliases, services, receivers, providers, explicit exported/enabled flags, permissions, and intent-filter presence) via bounded `aapt dump xmltree`.
- [x] Initial SDK compatibility observations from minSdk/targetSdk declarations, including API 30 project-baseline comparison and legacy permission/background behavior notes.
- [x] Safe metadata-only inventory of user-provided APK Set (.apks) archives, including base/split classification and size reporting without extraction.
- [x] Local manifest analysis for each APK Set entry using bounded temporary extraction, with package/version consistency observations.
- [x] Unified bounded local inventory for standalone APKs, APK Set archives, and recursive split-APK directories.
- [x] Unified local manifest analysis for standalone APKs, APK Set archives, and split directories, including package/version consistency observations.
- [x] Read-only extraction of all APK paths for one explicitly selected package into a new host directory, with strict remote-path validation, streaming size limits, and partial-output cleanup.
- Analyze extracted APK files through the unified local import workflow (manual next step; no automatic device-side actions).
- [x] Initial tracker/ad/analytics SDK component signatures with a versioned, conservative exact-match catalog and evidence output.
- [x] Consolidated local APK audit report in Markdown, JSON, and self-contained HTML.
**Exit:** locally analyzed, source-attributed privacy findings with qualified limitations.

## Gate B — Native host trust integration (prerequisite to execution)

- [x] Define nonce-bound authentication and exact-plan confirmation contracts.
- [x] Add a fail-closed host capability report and default provider.
- [x] Specify Windows desktop verification, macOS LocalAuthentication, Linux desktop-agent constraints, and app-owned confirmation UI requirements.
- [x] Add the cross-platform GPUI Kit desktop shell and read-only exact-plan review surface (PR #76 merged; cross-platform visual, accessibility, and RTL validation remain outstanding).
- [x] Commit the workspace `Cargo.lock` and apply workspace formatting (PR #77 merged; the post-format check still needs a fresh confirmation).
- [x] Address the first reported trust-store/ADB build and Clippy findings (PR #78 merged).
- [x] Merge PR #79 validation follow-up; subsequent local validation still exposed remaining blockers.
- [x] Add Windows GitHub Actions for formatting, workspace tests, and strict Clippy (PR #80 merged; initial run exposed newline/rustfmt drift before compilation).
- [x] Repair Windows newline handling and pin Rust 1.100.0 (actual PR #81 merged); a later formatting failure in actual PR #83 received an API-applied correction, but a new validation run is still required.
- [x] Document the native authentication safety boundary and fail-closed host requirements (PR #88); Windows desktop interop remains blocked on a reviewed safe HWND wrapper under `unsafe_code = forbid`.
- [ ] Implement and test native host authentication adapters (roadmap Batch #82; no production adapter exists).
- [ ] Wire the trusted confirmation surface to the nonce-bound coordinator and complete Gate B acceptance evidence (roadmap Batch #83; no trusted Confirm/Cancel decision path exists).

Gate B remains incomplete. The CLI/MCP paths remain unable to mint identity or confirmation evidence. See [Native Host Authentication](NATIVE_HOST_AUTHENTICATION.md) for platform requirements and the safe-wrapper blocker. See [Host Trust Integration](HOST_TRUST_INTEGRATION.md).

### Owner-approved sequencing adjustment (2026-12-02)

The owner-approved deferral remains in force: roadmap Batch #82 (native host authentication) and dependent Batch #83 (trusted confirmation) are not implemented. Actual PR #82 and PR #83 remain the first Batch #89 and Batch #84 slices; actual PR #84–#88 merged Batch #85, #86, #89, #90, and the Gate B documentation boundary. Those merges do not waive security gates. OS-key protection does not activate approvals, package revalidation remains observational, knowledge packs cannot execute, and the desktop UI remains read-only. No trusted approval or mutation path may be wired or enabled. Complete Gate B and Gate C acceptance, and validate Gate D on supported emulator fixtures, before any executor work (roadmap Batches #87/#88) and release readiness (Batch #91).

## Phase 4 — Safe Execution and Recovery (active)
- [x] Process-local approval records bound to immutable plan digests and device identity, with expiry, invalidation, validation, and bounded capacity.
- [x] Validated local operator/session context and bounded process-local session lifecycle.
- [x] Bind approvals to the exact operator/session and revalidate session state during approval validation.
- [x] Keep the approval service bound to one shared session registry so callers cannot substitute an alternate registry to bypass revocation.
- [x] Reject approval timestamps that predate cleanup plan creation.
- [x] Validate cleanup plan identifiers before recording approval.
- [x] Define opaque authenticated-principal and human-confirmation evidence contracts.
- [x] Bind public approval recording/validation to principal, exact plan digest, device, receipt, and active local session.
- [x] Enforce process-local single-use confirmation challenge IDs across cloned approval-service handles.
- [x] Bind authentication evidence to a fresh 256-bit OS-random nonce and confirmation receipts to a separate fresh nonce; reject cross-challenge evidence and same-visible-fields replay.
- [x] Add trusted application orchestration for authentication, exact-plan confirmation, and approval recording without a default provider.
- A real local authentication provider and trusted human-confirmation UI/OS boundary (the orchestration seam and nonce-bound evidence contracts exist; production adapters do not).
- Durable approval/session storage with crash consistency, retention, and recovery policy.
- Revalidate package version and signing-certificate identity immediately before each bounded execution batch.
- [x] Add a read-only preflight snapshot bound to an approval record, exact plan, selected device/build identity, and target package observations; reject drift on revalidation.
- [x] Add a trusted pre-execution guard that revalidates principal/receipt/session and device preconditions before each future bounded batch, with a configurable evidence-age limit.
- [x] Record privacy-preserving preflight and per-batch guard outcomes in a bounded, clone-shared in-memory audit log; reject writes at capacity without silent eviction.
- [x] Add regression tests for preflight rejection boundaries (missing/duplicate targets, device readiness, expiry, plan drift) and count-only audit serialization/clone-shared sequencing.
- [x] Expose a configurable pre-execution audit capacity and test fail-closed behavior, retained records, and capacity sharing across cloned guards.
- Approval records bound to live device state and revalidated execution preconditions, including package version/signature state where observable.
- Reversible disable/enable where supported.
- Approved permission changes where supported.
- Explicitly approved uninstall-for-user.
- Batch execution, precondition checks, verification, snapshots, supported inverse operations.
**Exit:** auditable end-to-end safe workflow.

## Phase 5 — Community Ecosystem
- Official signed data repository and update metadata.
- Cryptographic signature verification, pinned maintainer keys, key rotation, and signed revocation state.
- Community data-pack schema and validation CLI.
- Trusted source registry with explicit activation, revocation, and key-rotation policy.
- Device test submissions and compatibility evidence.
- Review workflow and contributor documentation.
- Later: reviewed plugin SDK, permission declaration, and isolation.
**Exit:** community contributions cannot bypass core policy.

## Phase 6 — Desktop GUI
- GUI consumes core application services.
- Device overview, scan findings, plan review, approval, execution, verification, and history.
- No duplicated cleanup logic.
**Exit:** GUI shares the same policy and execution behavior as CLI/MCP.

## Cross-phase quality gates

- Unit, integration, property, and contract tests.
- Android emulator and real-device coverage.
- Windows CI is enabled for the workspace; Linux and macOS CI expansion remains planned.
- Clippy, formatting, dependency checks, secret scanning, static analysis, and release integrity.
- Signed releases and verifiable checksums.
- English, Arabic RTL, and French localization tests.

## Post-PR #67 execution plan

The ordered remaining work is tracked in [REMAINING_WORK_BATCHES.md](REMAINING_WORK_BATCHES.md). That document is the detailed batch plan and dependency map. Do not begin a mutation-capable batch before its security prerequisites are accepted.

Batch 0 documentation baseline and PRs #59–#68 establish the pinned production root, durable signed repository metadata/cache binding, root rotation and lineage, bounded HTTPS retrieval, retry/backoff, ordered refresh, and explicit CLI/MCP refresh entrypoints. PR #69 completes the remaining Batch 1 lifecycle scope with per-user default trust storage, restrictive Unix permissions, symlink checks, a documented root-loss recovery policy, and opt-in fail-closed MCP startup refresh. Startup refresh is disabled unless the operator sets CLEANYOURPHONE_REFRESH_ON_STARTUP=1; CLI refresh remains explicit. Windows storage relies on inherited APPDATA ACLs, which are not verified by this code. OS key-store integration, authenticated backup, tamper-evident audit, and durable approval/session storage remain in Batch 5. The HTTPS rotation endpoint does not recover a lost or compromised sole root; recovery requires a separately reviewed release with a newly pinned root. There is no background daemon or OS resume scheduler. PR #69 is merged. PR #70 is merged and implements the community knowledge review/activation lifecycle; host review UI remains a later trusted-surface integration. PR #71 (merged) hardens authentication/confirmation evidence with cryptographic nonces. PR #73 (merged) adds the immutable exact-plan confirmation presentation and explicit cancellation contract. PR #74 proposes host capability reporting and a fail-closed default provider, but neither PR #73 nor #74 implements production authentication or a trusted UI. Gate B still requires actual native host authentication plus a real trusted app-owned confirmation surface, window-close/cancellation handling, and unsupported-host fail-closed behavior. PR #72 was closed without merge and did not change main.


### Durable approval storage foundation — roadmap Batch #84 (merged in actual GitHub PR #83)

- [x] Add an isolated SQLite schema for session context, opaque approval records, invalidation state, and unique challenge consumption.
- [x] Enforce configurable positive record limits and reject inserts without eviction.
- [x] Revoke a session and invalidate its stored unverified approvals in one transaction.
- [x] Keep stored approval snapshots explicitly unverified; do not wire the storage to production approval services.
- [ ] Complete authenticated approval/session rows, external audit-head checkpoint, authenticated backup/restore, filesystem ACL validation, key rotation/recovery, trusted service wiring, and crash-recovery acceptance.\n- [ ] Review and validate the initial Batch #85 OS-keyring/HMAC audit implementation before merging.

This is a reviewable storage slice, not Gate C completion and not permission to execute device operations.

### OS-protected integrity and audit foundation — Batch #85 (merged in PR #84)

PR #84 adds a per-database key stored in the native OS credential manager and an HMAC-linked, size-bounded SQLite audit chain. It does not authenticate the existing approval/session snapshots, encrypt the database, detect audit suffix truncation, or implement authenticated backup/restore. The implementation is merged; the latest main validation run has not yet reported a completed green conclusion.
### Batch #90 read-only desktop review foundation (merged in PR #87)

Merged PR #87 adds caller-fed read-only components for device/build overview, package inventory and findings, complete package-identity observations, and non-executable cleanup proposal presentation. The components do not open ADB sessions, refresh observations, confirm or execute plans, or mint trust evidence. Shared workflow orchestration, trusted confirmation, operation history, Arabic RTL, localization, accessibility, and cross-platform rendering acceptance remain incomplete.


## Verified state after PR #84–#88 — 2026-12-03

- PR #84: Batch #85 OS credential-store integrity key and HMAC audit-chain foundation merged. Gate C is partial: persisted session/approval/challenge rows are not individually authenticated; external audit-head anchoring, backup/restore, ACL verification and recovery remain open.
- PR #85: Batch #86 live package identity observation and preflight drift checks merged. Gate D still requires parser/backend acceptance, supported Android emulator coverage, and later per-batch revalidation integration.
- PR #86: Batch #89 deterministic export and offline signed-pack inspection merged. Offline verification has no persisted anti-rollback high-water mark and reports `rollback_unchecked`; it does not activate content. Protected offline signing, source/review workflow integration and OEM/ROM coverage remain open.
- PR #87: Batch #90 read-only GPUI device/package/proposal views merged. They are caller-fed and not wired to scan orchestration; trusted interaction, operation history, localization, accessibility, RTL and cross-platform acceptance remain open.
- PR #88: Gate B architecture boundary documentation merged; no native authenticator or trusted Confirm/Cancel surface is implemented. `HostTrustCapabilities::is_gate_b_ready()` must remain false.
- Latest observed Actions run on main commit `33c36ff6be901cb6dfe5ca8cbfed54247f9f0c5a` remained `in_progress` with formatting and strict-Clippy steps failed and workspace tests still running. Final success is not yet established.
