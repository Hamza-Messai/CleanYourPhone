# Roadmap

Each phase must produce testable deliverables. No phase silently expands the approved scope.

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
- [x] Add trusted application orchestration for authentication, exact-plan confirmation, and approval recording without a default provider.
- A real local authentication provider and trusted human-confirmation UI/OS boundary (the orchestration seam exists; production adapters do not).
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
- Windows, Linux, and macOS CI.
- Clippy, formatting, dependency checks, secret scanning, static analysis, and release integrity.
- Signed releases and verifiable checksums.
- English, Arabic RTL, and French localization tests.

## Post-PR #67 execution plan

The ordered remaining work is tracked in [REMAINING_WORK_BATCHES.md](REMAINING_WORK_BATCHES.md). That document is the detailed batch plan and dependency map. Do not begin a mutation-capable batch before its security prerequisites are accepted.

Batch 0 documentation baseline, the source-pinned production root, durable ETag/cache binding, production-root mismatch rejection, deterministic metadata refresh coordination, and durable fail-closed retry/backoff are merged. PR #64 adds signed root-key rotation with an ordered SQLite statement log replayed from the compiled root on production open; PR #65 adds bounded HTTPS retrieval and durable application of ordered signed rotation statements; PR #66 makes exact rotation replays idempotent while rejecting conflicting records; PR #67 orders the shared refresh coordinator as root rotations, then revocations, then repository index. PR #68 adds an explicit production refresh entrypoint shared by CLI and MCP, plus operator-controlled repository configuration. Ordinary commands remain offline and MCP refresh is an explicit tool call, not a startup side effect. Batch 1 remains active: protected platform storage, reviewed lost-root recovery, and a deliberate startup/resume policy remain outstanding. The HTTPS rotation endpoint does not recover a lost or compromised sole root. This is not a background daemon or OS scheduler. Do not begin Batch 2 until Batch 1 is explicitly closed. Later work remains explicit knowledge review/activation, production authentication, durable approvals, live package identity, and only then bounded execution and recovery.
