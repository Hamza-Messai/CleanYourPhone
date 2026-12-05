# Implementation Status

Updated: 2026-12-03 after PR #90 merged (24c98dc, CI run 47169699118 green: formatting/clippy/workspace tests). Actual PR #82 is the first Batch #89 CLI slice; #83 is Batch #84 SQLite storage; #84 is Batch #85 OS-key/audit foundation; #85 is Batch #86 live package identity; #86 is Batch #89 deterministic export and offline signed inspection; #87 is Batch #90 read-only desktop views; #88 documents Gate B native-authentication boundary; #89 reconciled docs; #90 pinned Rust 1.100.0 formatting/toolchain and wired protected durable-store integrity lifecycle audits.

### Offline knowledge pack authoring (actual PR #82; first Batch #89 slice)
- Added the `knowledge-pack` host-only CLI with `validate` and `digest` commands.
- Validation uses the existing schema parser, rejects inputs above 16 MiB, and reports `schema_valid_untrusted`; it does not verify signatures, query revocations, register sources, record review, or activate packs.
- Digest reports SHA-256 over exact input bytes without rewriting the file.
- Added tests for the bundled baseline, size rejection, and deterministic digest. No additional tests or CI were run during the current follow-up.
- Remaining #89 work: deterministic build/export, protected offline signing, source/review workflow integration, OEM/ROM evidence expansion, and contributor automation.

### Offline knowledge pack deterministic export (roadmap Batch #89; merged in PR #86)
- Added `knowledge-pack build INPUT --output OUTPUT` to parse/validate the existing schema and emit a deterministic JSON export.
- Export sorts profiles, packages, compatibility sets, dependency/service sets, and evidence references; it normalizes imported trust/provenance to untrusted schema-valid values and emits a final LF.
- Output is bounded to 16 MiB and is created with `create_new`; existing files are not overwritten. The export remains unsigned, unregistered, unreviewed, and inactive.
- Regression tests cover stable export under set ordering and removal of self-asserted trust. They have not been run. No signing or source/review integration is present.

### Offline signed knowledge inspection (roadmap Batch #89; merged in PR #86)
- Added `knowledge-pack verify-signed` accepting exact payload bytes, a signed manifest, an offline root/release-key rotation and revocation bundle, and a fresh signed source-revocation snapshot.
- Verification starts from the compiled production root, applies root-authorized root/release-key rotations and key revocations, checks the signed snapshot freshness and all source-revocation statements, then verifies pack signature, exact payload digest, source/pack/version binding, expiry, and minimum client version.
- The report status explicitly says `rollback_unchecked`; no trusted high-water mark or monotonic clock checkpoint is available in this standalone CLI.
- Successful verification leaves editorial trust `unverified` and reports `activated=false`. The command does not register, persist, review, or activate a pack.
- Trust metadata is bounded to 4 MiB per input and 1,024 statements per bundle section. Tests have not been run.

### Desktop read-only workspace foundation (roadmap Batch #90; merged in PR #87)
- Added caller-fed GPUI components for device overview, package findings, live package identity details, and non-executable cleanup proposal presentation.
- Components display only supplied data; they do not open ADB sessions, refresh observations, create approvals, or execute operations.
- No confirm/cancel/execute buttons or interaction handlers were added. Trusted confirmation and operation history remain deferred until Gate B and Gate C are accepted.
- The presentation components are merged but are not yet wired into shared scan orchestration. Localization, accessibility, and cross-platform rendering checks have not been run.

### Repository refresh host integration (Gate A partial)
- The shared application crate exposes a production refresh entrypoint using the pinned root and SQLite trust state. The default database path is per-user and platform-specific; the app-managed Unix trust directory/file are restricted to 0700/0600 and symlink database targets/direct parent directories are rejected. Custom Unix database files are mode 0600 without changing their parent directory. Windows uses APPDATA and inherited ACLs without verification.
- CLI exposes the explicit `repository-refresh` command. MCP exposes `refresh_repository_metadata`; startup refresh is opt-in via `CLEANYOURPHONE_REFRESH_ON_STARTUP=1` and fails closed before serving if configured refresh fails. Normal startup and inspection remain offline.
- Root rotations are applied before revocations and the signed index. No knowledge pack is activated.
- Lost-root policy is documented: no unsigned reset or remote root replacement; recovery requires a separately reviewed application release with a newly pinned root. Automated recovery is not implemented.
- Still incomplete: full authenticated approval/session/challenge row protection suitable for authorization after restart, authenticated backup/recovery, stronger independent/external audit-head anchoring, Windows ACL verification, production trusted approval/session wiring and integrity validation, and any OS resume scheduler. Actual PR #83 implements the first Batch #84 SQLite storage slice. Persisted approval payloads remain unverified and cannot authorize actions. Merged PR #84 adds an OS credential-store integrity key and HMAC audit-chain foundation; CI recovery wires file-backed stores to provision/verify integrity on protected open and append bounded audit events for session/approval/challenge lifecycle operations. PR #93 makes protected snapshot reads fail closed on retained HMAC-audit corruption. Merged PR #94 adds per-row payload MACs for session/approval rows in protected stores and verifies them on protected reads; this detects row tamper but does not by itself make persisted rows trusted for authorization, and it does not cover challenge rows, backup, ACLs, or key rotation/recovery. Merged PR #95 adds a host-credential-store audit-head checkpoint for protected stores and fails closed on missing/mismatch, which detects retained-chain suffix truncation; it is not a remote/external anchor and does not authenticate row payloads for authorization. Merged PR #96 reconciles the crash window where DB audit rows committed but checkpoint write did not: when the checkpoint matches a verified chain prefix and the retained tail verifies under the OS key, the checkpoint is advanced to the verified head; mismatched/non-prefix checkpoints still fail closed. Merged PR #97 adds a protected-store backup manifest export that binds DB bytes, key fingerprint metadata, verified audit head, and checkpoint state. Merged PR #98 adds fail-closed manifest verification against current protected-store state/bytes. Merged PR #99 hardens protected durable-store path handling (reject symlink parent/target, create-new 0600 Unix DB file before open, chmod existing Unix DB file) but does not verify Windows ACLs. Merged PR #100 adds a read-only backup-candidate preflight (manifest shape + bytes hash/size + SQLite header/schema version check) with no restore/import, no OS-key/HMAC authenticity verification, and no authorization trust. Merged PR #101 adds read-only backup-candidate authenticated inspection (given an integrity key) verifying manifest/bytes binding, schema, key fingerprint metadata, HMAC audit-chain integrity, session/approval payload MACs, and DB checkpoint-active marker; it does NOT verify the OS keyring external checkpoint, does NOT restore/import, does NOT make rows trusted for authorization, and does NOT implement key rotation/recovery or Windows ACL verification. Merged PR #102 adds read-only restore-candidate verification (candidate integrity + compatibility with current protected-store state: key fingerprint match, audit-chain continuity, checkpoint compatibility); it does NOT perform import, does NOT rotate keys, does NOT trust rows for authorization, and does NOT implement key rotation/recovery or Windows ACL verification. Merged PR #103 adds a fail-closed verified restore-copy write path that verifies candidate integrity/compatibility then writes bytes only to a NEW destination (no overwrite, no active-store swap), re-verifies written bytes, and never imports rows into the active store or makes them trusted for authorization. Merged PR #104 adds a read-only verified restore-copy plan (reports candidate compatibility and destination overwrite risk) with no write/import/swap. PR-96j (this branch) adds a read-only restore-apply preflight (verifies current protected-store integrity/checkpoint state and candidate compatibility, reports manual restore-copy readiness/overwrite risk) with no write/import/swap; it does NOT perform authenticated import/swap, does NOT rotate/recover keys, does NOT verify the OS-keyring external checkpoint for candidate bytes alone, does NOT make rows trusted for authorization, and does NOT implement Windows ACL verification.

### Gate B — native host authentication and trusted confirmation (not implemented; roadmap Batches #82–#83)
- The application retains nonce-bound authentication/confirmation contracts, the exact-plan view, and the default fail-closed host provider. No production Windows/macOS/Linux authenticator or trusted Confirm/Cancel decision path exists.
- Platform requirements and the implementation boundary are documented in `docs/NATIVE_HOST_AUTHENTICATION.md`.
- Windows desktop UserConsentVerifier requires an app-owned `HWND`; its current Rust desktop interop binding is `unsafe`, while this workspace forbids unsafe code. No lint relaxation or unreviewed FFI wrapper is acceptable. A reviewed safe binding and HWND ownership contract are prerequisites.
- macOS LocalAuthentication and Linux interactive desktop-agent adapters also require reviewed safe bindings and stable OS-account-to-`LocalOperatorId` mapping.
- OS user verification and human consent remain separate. Authentication alone must never approve a cleanup plan; the exact immutable plan requires an app-owned explicit Confirm/Cancel decision with close/Escape/timeout/provider-error cancellation.
- No code path claims native authentication. `HostTrustCapabilities::is_gate_b_ready()` remains false and `FailClosedHostTrustProvider` remains the default. PR #88 documents the boundary only. Gate B is incomplete; no trusted approval or device mutation is enabled.

### Gate B — challenge evidence and confirmation presentation (contract foundation)
- Authentication and human-confirmation challenges now carry independently generated 256-bit OS-random nonces; random-source failure rejects challenge creation.
- Authenticated-principal evidence is bound to the SHA-256 digest of the exact authentication challenge nonce and is rejected when presented for another challenge, even if the visible correlation ID/operator/time fields match.
- Human-confirmation receipts retain and validate the exact confirmation nonce, preventing replay against a newly issued challenge with identical visible fields.
- The complete serialized cleanup-plan digest and selected device remain bound to the confirmation challenge; the plan digest also commits to the proposed operation list.
- PR #73 adds an immutable `TrustedConfirmationView` bound to the plan digest and selected device; it carries the exact plan items, proposed operations, rationale, and preconditions to the confirmation provider. A cancellation decision exits before creating an approval record.
- PR #74 adds compile-time host identification, an explicit capability report, and a default provider that rejects authentication and confirmation until reviewed native adapters are installed. Host detection is informational and never proves user identity.
- PR #75 documents the platform integration contract: Windows desktop UserConsentVerifier interop requires an owning HWND; macOS uses LocalAuthentication policy evaluation; Linux requires a supported interactive desktop/authentication-agent path. It also defines exact-plan UI requirements. The desktop shell is actual PR #76. Actual PR #80 enables Windows GitHub Actions validation, and actual PR #81 contains the follow-up formatting/build/test/Clippy repairs. Actual PR #82 instead delivers the first Batch #89 authoring CLI slice; actual PR #83 delivers the first Batch #84 durable storage slice. Native authentication and trusted confirmation remain deferred roadmap Batch #82 and Batch #83 work, not completed GitHub PRs.
- PR #76 is merged. It adds an independent `clean-your-phone-desktop` crate using exact-pinned GPUI Kit `=0.12.0`, a minimal native desktop window, and a reusable read-only `ConfirmationReview` renderer that consumes the immutable `TrustedConfirmationView`. It displays the selected device, plan digest, executable status, and every operation's action, classification, risk, confidence, rationale, preconditions, policy decision, and evidence references. The shared application crate remains GUI-independent. The startup shell does not create a plan or connect a provider; the review component has no Confirm action and cannot mint trust evidence.
- PR #77 adds the workspace `Cargo.lock` and applies `cargo fmt --all` across the workspace.
- PR #78 is merged and contains the first build/Clippy repair batch, including the trust-store evidence mapping, explicit ADB extraction vector type, and resolver enum-size reductions. The subsequent Windows validation report exposed additional app, trust-store test, APK test, and strict-Clippy issues; the formatter check was not repeated after the formatter command.
- PR #79 is merged but the subsequent local report still exposed CLI/MCP serialization, test dependency, and authentication-test compile errors. PR #80 adds a Windows CI workflow for formatting, all-target workspace tests, and strict Clippy. Its initial run exposed newline-style and formatter-version drift before reaching compilation; PR #81 addresses these reproducibility and compile/test/lint issues. CI is not green until PR #81 completes successfully.
- **Still not implemented:** production Windows/macOS/Linux authentication adapters, OS-account mapping, wiring the review component into `HumanConfirmationProvider`/`TrustedApprovalCoordinator`, deliberate confirm/cancel decisions, window-close/Escape cancellation delivery, durable challenge consumption through the coordinator across restart, and authenticated reviewer identity. The Windows HWND/unsafe-binding constraint and safe-wrapper requirement are documented in `docs/NATIVE_HOST_AUTHENTICATION.md`. PR #76 and PR #87 are read-only presentation foundations only; PRs #77–#81 are build/quality maintenance. PR #88 documents the native-authentication blocker but does not implement a provider. Actual PR #82 and #83 implement unrelated initial slices for Batch #89 and Batch #84 respectively. Native authentication and trusted confirmation remain future roadmap batches and were intentionally deferred by the owner. Test providers remain test-only. The fail-closed provider is not a mock success path. Gate B is incomplete; no approval workflow or mutation path is enabled.

## Active phase

**Phase 4 — Safe Execution and Recovery (read-only and isolated trust foundations; no production provider or mutation executor)**

## Implemented source areas

### Signed knowledge verification foundation (Gate A partial)
- Ed25519 verification of a domain-separated canonical manifest bound to the SHA-256 digest of the exact pack bytes.
- Pinned public-key registry with root/release roles, sequence validity, root-authorized release-key addition, and root-authorized key revocation.
- Pack identity/version binding, expiry, minimum-client-version checks, 16 MiB payload limit, and rollback comparison when a trusted high-water mark is supplied.
- Signature validity remains separate from editorial review and source activation. PR #70 persists signature-verified community packs as pending review, stores exact-digest review decisions and activation history, and exposes explicit activation/deactivation/rollback APIs. Verified status alone never activates or promotes editorial trust; CLI/MCP still use the bundled baseline only.
- The first production Ed25519 root public key is now compiled into the knowledge trust bundle with an independently recomputed SHA-256 fingerprint check. `SqliteTrustStore::open_production` provisions new databases and now fails closed for existing databases unless every compiled production root is present byte-for-byte in a verified signed rotation lineage and at least one active root remains; it never silently overwrites or reconciles legacy roots. This is a pinned source-level bootstrap, not a root-bundle update channel. Durable ETag/cache coordination for signed indexes and index-bound manifests is implemented; SQLite schema v9 records signed root-rotation lineage and reviewed community-pack lifecycle state. The MCP host supports opt-in fail-closed startup refresh; CLI refresh remains explicit. Default per-user trust storage and Unix permissions are implemented; custom parent permissions are preserved. PR #70 adds persistent community-source/pack lifecycle, exact-digest review, explicit activation/deactivation, and rollback APIs in SQLite schema v9. These APIs are not exposed through CLI/MCP, and hosts still analyze the bundled baseline only. Automated lost-root recovery, OS key-store integration, Windows ACL verification, authenticated backup, and tamper-evident audit remain incomplete. Durable per-source anti-rollback, key/source revocation, signed revocation snapshot freshness, and root-signed repository-index discovery with persisted index anti-rollback are implemented. Explicit reviewed-pack activation is implemented for registered community sources at the trust-store/application API boundary; official source registration, CLI/MCP review UI, and trusted reviewer authentication are not implemented. Gate A remains incomplete. Gate A remains incomplete.



### Signed revocation snapshot freshness (Gate A partial)
- Added root-signed, domain-separated snapshot envelopes with monotonic snapshot sequence, issuance/expiry times, sorted unique source statements, and individual statement signature verification.
- Trust-store schema v9 stores the last accepted revocation-snapshot sequence and expiry/checkpoint, plus the accepted signed repository-index sequence, canonical digest, validity window, and last-observed wall-clock checkpoint.
- Snapshot statements and the freshness checkpoint are committed atomically; invalid/conflicting snapshots and sequence rollback fail closed.
- Enforces a maximum 24-hour snapshot validity interval, rejects local clock rollback relative to the persisted last-checkpoint, and requires a fresh verified snapshot before accepting any new signed knowledge pack.
- Schema v1 through v4 databases migrate forward without replacing configured public roots.
- The shared application service exposes snapshot application and freshness checks.
- The bounded HTTPS transport fetches a root-signed discovery index, verifies it against persisted root keys, and atomically persists its anti-rollback checkpoint. Index entries bind exact manifest response digests and pack identity/version/sequence; the client checks these before returning release-signed manifests. Still missing: automated lost-root recovery, OS key-store integration, Windows ACL verification, authenticated backup, tamper-evident audit, and explicit reviewed-pack activation. The manual root-loss policy is documented; opt-in MCP startup refresh and default per-user storage are implemented.

### Gate C — OS-protected integrity and authenticated audit (partial; Batch #85 merged in PR #84)
- PR #84 adds a random per-database 256-bit integrity key held in Windows Credential Manager, macOS Keychain, or Linux Secret Service, and stores only its SHA-256 fingerprint in SQLite.
- First-time provisioning is serialized with an SQLite IMMEDIATE transaction. Missing, inaccessible, malformed, orphaned, or mismatched credentials fail closed; no plaintext key-file or environment-variable fallback exists.
- The merged foundation adds a bounded HMAC-SHA-256 audit chain, verifies retained records before append, rejects record/payload-limit overflow, and explicitly reports that suffix truncation is not protected. CI recovery exposes and wires this through SqliteDurableApprovalStore::open_protected and lifecycle audit events; full row authentication and external anchoring remain incomplete.
- This work is merged but its latest main validation is unresolved. It does not authenticate persisted approval/session rows, encrypt the database, establish an external audit-head anchor, implement backup/restore, verify filesystem ACLs, or enable approval services or device mutations.

### Gate D — live package identity and revalidation (partial; Batch #86 merged in PR #85)
- Added a read-only `AndroidPackageIdentity` model and an optional backend observation contract. Backends without complete identity return no observation; preflight rejects missing identity.
- The ADB implementation reads the foreground Android user, exact package version/app ID and per-user installed/enabled/hidden/suspended state, APK code paths, and base/split APK paths.
- It extracts all installed APK splits to a private host temporary directory, checks package name/version with local `aapt`, verifies signer certificates with local `apksigner`, and requires identical SHA-256 signer sets across splits.
- It re-reads user, package metadata, and APK paths after extraction/verification and rejects in-flight package updates or user switches. Temporary files are removed before returning.
- Preflight evidence now binds complete target package identities and rejects version/signer/path/user-state drift on revalidation. Parser/preflight regression tests were added but not run.
- This implementation is merged, but its regression tests have not been confirmed green in the latest main validation run. Gate D remains incomplete: no emulator/device acceptance evidence, no atomic PackageManager snapshot, no mutation executor, and no per-batch execution integration exist. No Android device was accessed while authoring.

### Phase 1 — Core Foundation
- Rust workspace with core, application, ADB, CLI, and MCP crates.
- Validated domain models, central risk policy, read-only ports, and count-only in-memory audit.
- Bounded read-only ADB adapter, device discovery, allow-listed build properties, package inventory, and streamed package APK extraction with strict path/size/count limits.
- ADB inventory parsing now rejects duplicate device serials and duplicate package identifiers rather than allowing ambiguous device selection or silently discarding conflicting package observations.
- CLI diagnostics, device listing, device info, package inventory.
- stdio MCP read-only discovery and inspection tools.

### Phase 2 — Device Intelligence
- Separate `clean-your-phone-knowledge` crate; knowledge remains independent from core policy.
- Versioned schema v1 with source metadata, trust/validation labels, compatibility scopes, package classification, confidence, risk, dependencies, service relationships, and evidence references.
- Bundled data-only baseline with 32 exact Google Pixel model/codename profiles sourced from the AOSP device-codename reference (static snapshot; project API floor 30).
- Imported pack parser downgrades source trust/signature claims and normalizes nested profile/package evidence provenance to the pack source/version; pack/source/version metadata, evidence identifiers, dependency lists, and compatibility/service values receive bounded validation. This is schema/provenance hygiene, not cryptographic source authentication.
- Deterministic exact profile matching with explicit ambiguity; supplied facts that conflict with constrained profile identifiers reject the candidate, and manufacturer-only matches are insufficient.
- Knowledge-pack validation rejects duplicate profile identifiers within a single pack while still surfacing equal matches across separate sources as ambiguity.
- Package resolution that excludes incompatible records, skips invalid/revoked sources, preserves contradictory classification/risk records, and binds evidence provenance to the actual pack source.
- Read-only package analysis with conservative candidate rules, system/unknown-origin exclusion, dependency and service-consumer protection; proposals require complete reviewed dependency coverage for the entire selected inventory.
- Dependency-graph and service-topology completeness are separate assertions; either missing/incomplete graph coverage blocks candidate generation. Known service consumers protect their provider.
- Non-executable cleanup proposal generation with exact targets, evidence, risk/confidence, preconditions, and approval-required policy decisions.
- Shared application analysis workflow used by CLI and MCP.
- CLI `analyze --serial` and MCP `analyze_device_packages`.

### Phase 3 — Privacy and APK Analysis
- Validated package identifier type to prevent unsafe remote-shell argument values.
- Read-only `dumpsys package <package>` query through bounded ADB process execution.
- Parser for requested permissions and install/runtime grant states; unknown grant states remain unknown.
- Expanded local permission sensitivity rules covering sensitive messaging and call-history variants, legacy and modern nearby-device permissions, UWB ranging, Android Privacy Sandbox advertising signals, media location metadata, overlay/package-management special access, accessibility services, app-usage visibility, exact alarms, battery-optimization exemption requests, and typed foreground-service declarations.
- Permission classifications are conservative labels for declared capabilities; special app access and manifest declarations are not treated as proof of runtime grants or actual app behavior.
- Shared application service with count-only audit event; CLI `permissions` command and MCP `inspect_package_permissions` tool.
- Findings explicitly distinguish capability/permission metadata from proof of actual access or data transmission.
- Read-only package-scoped `cmd appops get` inspection with bounded parsing, preserved unfamiliar modes, CLI `appops`, MCP `inspect_package_app_ops`, and count-only audit.
- New `clean-your-phone-apk` crate: bounded, timeout-limited local `aapt dump badging` runner and parser for package/version, min/target SDK, requested manifest permissions, launchable activity, native ABI metadata, and explicit/optional/implied hardware and software feature declarations including OpenGL ES metadata. Feature requirements are preserved as unknown when not explicit. CLI `apk-metadata` accepts a user-selected local APK and optional `--aapt-path`; no device access or upload.
- Bounded local `apksigner verify --verbose --print-certs` client with canonicalized APK path, 30-second timeout, capped stdout/stderr, and 1 GiB input limit. Parses signer count, verified scheme states, certificate DN, and SHA-256/SHA-1/MD5 fingerprints. CLI `apk-signature` supports human and JSON output; it does not infer publisher trust from a fingerprint.
- Local SDK compatibility analysis from numeric minSdk/targetSdk declarations, with best-effort Android release mapping and conservative API 30 baseline, legacy runtime-permission, and background-execution observations. Unknown and preview values remain unknown; no vulnerability score is inferred. CLI `apk-sdk-analysis` supports human and JSON output.
- Bounded local `aapt dump xmltree APK AndroidManifest.xml` component inventory with a 30-second timeout, 8 MiB output cap, and 1 GiB input limit. Parses activity, activity-alias, service, receiver, and provider declarations; explicit exported/enabled flags, permission, and intent-filter presence. Also captures explicit application-level `debuggable`, `allowBackup`, `usesCleartextTraffic`, `testOnly`, `requestLegacyExternalStorage`, and `networkSecurityConfig` declarations. Unspecified values remain unknown; platform defaults and effective runtime policy are not inferred. CLI `apk-components` supports human and JSON output.
- Tracker/ad/analytics SDK detection using catalog v1.2.0 with exact manifest component names for Google Mobile Ads, Meta Audience Network, Unity Ads, AppLovin, Firebase Measurement, AppsFlyer, Adjust, Chartboost, Liftoff Monetize (Vungle), ironSource, Pangle, and InMobi. Results retain component evidence, category, and match confidence; broad namespace/permission heuristics are excluded. CLI `apk-trackers` supports human and JSON output. This is partial static coverage, not proof of SDK execution or data transmission.
- Read-only device APK extraction for one explicitly selected serial/package via CLI `apk-extract` and MCP `extract_package_apks`; `pm path` output is restricted to known Android APK roots and remote files are streamed through `exec-out cat` into a newly created host package directory. Per-file 1 GiB, aggregate 4 GiB, and 256-file limits apply; partial host outputs are cleaned up on transfer failure. The device is not modified.
- Integrated device APK extraction with the unified local manifest analyzer through CLI `apk-device-analyze` and MCP `extract_and_analyze_package_apks`. The workflow first performs the existing bounded read-only extraction, then analyzes the resulting host-side package directory using local `aapt`; an analysis failure explicitly preserves and reports the extracted directory rather than implying extraction was rolled back.
- Unified local APK input inventory and manifest analysis for a single `.apk`, an `.apks` archive, or a recursive split-APK directory via `apk-import-inspect` and `apk-import-analyze`. Directory discovery is deterministic and bounded (16 levels, 16,384 visited entries, 4,096 APKs, 1 GiB per APK, 4 GiB total); symbolic links are rejected. Standalone and directory APKs are inspected in place; APK Set entries reuse the existing bounded one-at-a-time temporary extraction path. Package/version identity mismatches are surfaced against Base (or Standalone) metadata. No APK code execution, device access, or network.
- Consolidated `apk-report` command gathers local metadata, requested permissions with the existing permission sensitivity/domain rules, features, signature verification, explicit application-level security declarations, component inventory, explicit exported-component exposure observations, SDK compatibility observations, and tracker indicators into Markdown, JSON, or a self-contained offline HTML document. HTML output escapes untrusted APK-derived values and includes responsive, print-friendly styling without external assets or scripts. Component findings preserve unknown exported state and distinguish component-level permission declarations; application-level permission inheritance and runtime reachability are not evaluated. APK-only permission grant state remains unknown; the report does not infer runtime access. Reports can be saved to a user-selected local path and intentionally omit the source APK path.

### Phase 4 — Safe Execution and Recovery (isolated persistence foundation; no production providers or executor)
- Process-local approval records bound to the SHA-256 digest of the complete serialized cleanup plan, explicitly selected device, local operator ID, and session ID.
- Bounded approval registry (default maximum 1,024 records; configurable non-zero capacity), shared by cloned handles, with no automatic eviction.
- Approval recording and validation use the session registry owned by the same `PlanApprovalService`; callers cannot inject an alternate registry per operation. Cloned approval-service handles share both approval and session state.
- Session registration and owner-scoped revocation are exposed through the approval service, ensuring revocation updates the exact registry used by approval validation.
- Approval expiry, explicit invalidation, duplicate-ID rejection, capacity enforcement, and validation against plan edits/device/session mismatch.
- Approval rejects malformed or duplicate package targets, confidence values above 100, and classifications/risks outside the conservative plan-candidate set.
- Approval timestamps earlier than the cleanup plan creation timestamp are rejected; an approval at the exact creation timestamp remains valid.
- Cleanup plan identifiers are validated with the same bounded ASCII identifier policy as approval IDs; malformed, whitespace, path-like, control-character, and oversized values are rejected.
- Added opaque authenticated-principal and human-confirmation evidence contracts; no provider implementation is present, and local operator/session context remains non-authenticating.
- The public approval path now requires principal, exact-plan/device challenge, and opaque confirmation receipt; local-context-only approve/validate methods are crate-private.
- Trusted approval records retain principal/challenge/confirmation timestamps, and confirmation challenge IDs are single-use within the bounded process-local service shared by clones.
- Trusted approval validation rechecks the same principal, challenge, receipt, plan digest, device, local session, and time window.
- Approval records remain process-local and non-executable; no device-changing backend or executor is present.

### Phase 4 — Local operator and session context foundation
- Added a bounded process-local session lifecycle service with explicit registration, owner-scoped validation and revocation, duplicate-ID rejection, and clone-shared capacity enforcement. Expired/revoked records are not silently evicted.
- Session registration accepts an already constructed local context; it is not an authentication provider and does not decide who may log in. Session records remain volatile and are not linked to approvals or execution.
- Validated local operator and session identifiers (bounded ASCII allow-list; deserialization cannot bypass identifier validation).
- Local operator labels are explicitly not authenticated accounts. Session context binds to one operator, has a bounded validity window, supports revocation in the domain model, and rejects mismatched, future, expired, or revoked sessions.
- Approval records now capture the local operator ID and session ID. Recording validates the session at approval time; validating an approval rechecks that exact operator/session against the process-local session registry, so session expiry or revocation blocks further validation.
- These primitives do not authenticate a human, issue credentials/tokens, persist sessions, or authorize device execution. Local operator/session binding is contextual attribution only, not proof of a verified person or trusted human confirmation. Both registries remain process-local.

- Knowledge pack validation now rejects malformed pack IDs/versions, blank/control-containing or oversized metadata, invalid evidence source/record/version identifiers, duplicate/self-dependencies, and duplicate or invalid compatibility/service values. Imported evidence cannot preserve self-asserted source IDs, trust labels, or signature states through `parse_pack`.
- Package resolution validates the requested package identifier and no longer uses self-asserted trust labels to rank consistent records; classification/risk conflicts remain explicit.

### Durable knowledge trust store foundation (Gate A partial)
- SQLite-backed local storage for public root/release keys, root-authorized revocations, per-source accepted sequence checkpoints, and the accepted root-signed repository-index sequence (schema v8, including the bounded response cache, durable metadata-refresh retry state, and signed root-rotation log).
- Signature verification and source high-water advancement are committed in one transaction, preventing replay after a successful acceptance. Root-signed repository-index verification and its monotonic sequence checkpoint are likewise committed atomically; schema v1-v7 migrate forward to v8.
- Initial root provisioning is allowed only for an empty trust database; later opens use persisted trust state and cannot silently replace it.
- WAL and FULL synchronous mode are enabled. The caller must select a private per-user data path and enforce OS file permissions. OS key-store integration and authenticated backup/restore remain outstanding.

### Signed source revocation and application verification boundary (Gate A partial)
- Added root-signed, domain-separated source-revocation statements with explicit source ID, inclusive effective sequence, issuance timestamp, reason, and signature.
- The SQLite trust store schema migrates from version 1 to version 2 and persists source revocations immutably; duplicate/replacement statements are rejected.
- Signed pack acceptance checks persisted source revocation before signature acceptance and rejects packs at or above the effective sequence.
- Added an application-layer `SignedKnowledgeService` that exposes durable pack verification, key rotation, key revocation, and source revocation. It does not activate packs or change editorial trust.
- Signed metadata structs reject unknown JSON fields.
- Added regression source tests for schema migration, source revocation authorization, duplicate revocation rejection, and revoked-source pack rejection.
- Added `docs/SIGNED_KNOWLEDGE_REPOSITORY.md` describing the transport format, root/release trust chain, revocation freshness policy, downloader requirements, and activation boundary.
- Signed revocation snapshot sequence/freshness persistence is implemented in the trust store. A bounded HTTPS repository client fetches root-signed snapshots and applies them through `SignedKnowledgeService`; it fetches payloads only into the content-addressed staging cache after digest verification. Root-signed repository discovery indexes are validated against pinned roots and their sequence/digest/freshness checkpoint is committed to SQLite; indexed manifest bytes are checked against the signed index digest and identity before release-signature verification.
- The HTTP client is configured for one HTTPS origin, disables redirects, applies connection/total timeouts, rejects unsafe relative paths, and streams responses under 2 MiB snapshot / 16 MiB payload limits.
- Implemented after the HTTPS transport foundation: signed-pack manifest envelope retrieval with structural validation, SQLite-backed ETag/If-None-Match persistence for root-index and index-bound manifest representations, exact-byte SHA-256 checks, signed-binding/sequence/expiry checks on 304 reuse, and bounded retries for transient GET failures. MCP startup refresh is opt-in and fail-closed; CLI refresh remains explicit. Still missing: OS key-store and database integrity protection, authenticated backup/restore, tamper-evident audit, Windows ACL verification, automated lost-root recovery, and explicit reviewed-pack activation. Cached representations are revalidated; a 304 is not signature evidence or activation authorization.

## Explicitly not implemented

- Any device-changing ADB operation or execution engine.
- Real authentication and human-confirmation provider implementations; persisted approval/session history, plan-signing keys, and precondition revalidation during execution.
- Approval registry capacity management across process restarts; current limits apply only to one in-memory service instance.
- Reversible disable/enable, approved permission changes, uninstall-for-user, bounded batching, verification, snapshots, or recovery.
- Broader reviewed tracker/ad/analytics signature coverage and complete permission-rule coverage.
- Knowledge repository networking, cryptographic signature verification, pinned-key management/rotation, signed revocation, source activation, or community pack import command.
- GUI.

## Preflight and audit regression coverage

The source includes additional negative-path fixtures for read-only preflight: missing target package, duplicate inventory entries, an unauthorized/not-ready device state, approval expiry at the exact boundary, and plan changes between capture and revalidation. Audit-log tests also cover sequence ordering across cloned handles and confirm that serialized preflight events expose only declared count/outcome fields rather than package, serial, or challenge identifiers. These tests are source additions; they have not been executed in the authoring environment.

## Verification

- Rust/Cargo tooling was unavailable in the authoring environment; `cargo fmt`, Clippy, and tests were not run.
- No GitHub Actions/CI workflow was added or run.
- No ADB command was run and no Android device was connected or accessed.
- The implementation was reviewed statically only; maintainers must run the documented offline Cargo checks before merge.


## Trusted approval orchestration foundation

The application layer now provides a coordinator that sequences the existing opaque trust contracts:
authentication challenge → authenticated principal validation → exact plan/device confirmation challenge → trusted confirmation receipt validation → process-local approval recording. A returned grant retains the non-serializable evidence required for subsequent approval validation. The coordinator has no default providers, and the test providers are private test fixtures only; no production authentication or human-confirmation implementation is shipped. Challenge IDs must be generated inside trusted application wiring and must never be accepted from an agent as proof. The coordinator does not execute device operations or revalidate live Android state.


## Read-only device preflight foundation

Added an application-layer preflight service that checks approval plan/device/time binding, confirms the selected device is uniquely connected and ready, and captures exact target-package observations. The merged PR #85 extends this evidence with live package version, app ID, foreground user, installed/enabled/hidden/suspended state, exact APK paths, and verified signer SHA-256 fingerprints for every split. Revalidation compares complete identities and rejects drift. The evidence remains opaque and process-local; it is an observation, not authorization. The multi-command read-only collection is bounded by re-reading user/package metadata and APK paths, but it cannot guarantee an atomic PackageManager snapshot or eliminate every privileged TOCTOU race. This implementation is merged but not emulator-accepted; no executor consumes it.


## Trusted pre-execution gate

The application now provides a read-only pre-execution guard that validates the opaque trusted approval grant (including principal, human-confirmation receipt, plan, device, and active session) before capturing device preflight evidence. Before each future bounded batch, the guard repeats trusted approval validation and re-reads the selected device/build identity and target package observations. Evidence has a configurable positive maximum age (30 seconds by default); stale evidence, clock rollback, approval/session expiry or revocation, and observed state drift fail closed. The guard returns a timestamped check result, not an authorization token. No executor consumes it, and the time-of-check/time-of-use gap remains.


## Bounded trusted pre-execution audit

The pre-execution guard now records count-only success and rejection events for preflight capture and per-batch revalidation. Events intentionally omit serials, package names, plan contents, challenge identifiers, and credentials. The shared in-memory audit log has a configurable positive capacity (10,000 by default), rejects writes when full, and never silently evicts records. Audit append failure blocks the guard from returning a successful evidence/check result. The log remains volatile and is not tamper-evident or durable. The guard also exposes an explicit constructor for selecting a bounded audit capacity; capacity exhaustion and clone-shared exhaustion are covered by source regression tests, and the existing record remains intact when a new append is rejected. Sequence-number overflow is also covered by a regression test that verifies no record is appended.


## Post-PR #67 planning baseline

The detailed remaining work and its security dependencies are maintained in [REMAINING_WORK_BATCHES.md](REMAINING_WORK_BATCHES.md). PRs #58–#66 establish documentation reconciliation, production-root bootstrap, durable ETag/cache binding, production-root mismatch rejection, deterministic refresh policy and retry/backoff, signed root-key rotation, HTTPS rotation distribution, and idempotent exact replay. The refresh coordinator applies root rotations before revocations and the repository index. PR #69 completes Batch 1 with per-user default trust storage, restrictive Unix permissions, an adopted manual root-loss recovery policy, and opt-in fail-closed MCP startup refresh. Windows inherited APPDATA ACLs are not verified. OS key-store integration, authenticated backup, tamper-evident audit, and production approval/session wiring remain later work; the isolated SQLite storage slice is proposed in PR #84 and is not yet trusted or wired to the process-local services. PR #69 is merged. PR #70 implements the persistent community-pack review/activation lifecycle at the trust-store/application API boundary; CLI/MCP review surfaces and trusted reviewer authentication remain future work. Later work covers production authentication and confirmation, durable approvals and OS-protected storage, live package identity, and finally bounded mutation with verification and recovery.

The presence of a planned batch does not mean its capability exists. No device-changing ADB operation or production mutation path is implemented or authorized. Do not describe the project as execution-ready until Gates A–E and their acceptance criteria are satisfied.

### Repository metadata refresh policy (Gate A partial)
- `RepositoryRefreshPolicy` evaluates persisted signed-index and revocation-snapshot expiry checkpoints and marks missing, invalid, future-dated, expired, or within-six-hours-of-expiry metadata as due.
- `refresh_due` refreshes revocation snapshots before the signed repository index, using the bounded HTTPS client and existing durable ETag/cache verification paths.
- The coordinator returns errors on refresh failures; callers must keep new activation blocked. It does not activate packs.
- Signed root rotation is now available through `RootRotationStatement` and `SignedKnowledgeService::apply_root_rotation`. The outgoing root signs a successor root and effective sequence; the old root is revoked at the exact sequence the successor becomes valid. The signed statement is appended atomically to `root_rotation_log`.
- Production trust-store opening replays the ordered root-rotation log from the compiled fingerprint-pinned root and requires the resulting root records to match persisted root rows exactly. This allows a rotated, revoked compiled root to remain the historical trust anchor while rejecting unrecorded root injection.
- The HTTPS repository client can fetch an ordered JSON array of up to 64 root-rotation statements (256 KiB maximum) from a configured relative endpoint and apply each through the durable service API. An empty array is a valid no-op. Exact replays are idempotent only when the parsed statement and signing-byte digest match the durable record; a conflicting statement at the same effective sequence fails closed. New statements commit individually, so a later invalid statement can leave an earlier valid prefix committed. This allows a complete bounded chain to be served repeatedly on startup/resume. This is distribution of continuity-preserving rotations, not lost-root recovery or a separate authenticated root-bundle channel. No private key material is stored or accepted.
- The coordinator applies root rotations before revocations and the repository index on every invocation; exact replay is a no-op and conflicting records fail closed. Hosts still must invoke it from an explicit startup/resume lifecycle with a production trust-store path and configured HTTPS endpoints. No background daemon, timer, platform scheduler, or host lifecycle hook is installed yet; durable retry timing is stored in SQLite and enforced fail-closed by the coordinator.
- SQLite schema v8 persists independent retry checkpoints for revocation snapshots and repository indexes. Failed refreshes use deterministic exponential backoff (30 seconds initially, capped at six hours); successful acceptance clears only its own retry state. Raw error text is not persisted. A refresh deferred by backoff returns an explicit error so callers cannot treat stale metadata as refreshed. This remains invocation-based: no timer, daemon, OS scheduler, or host lifecycle hook is installed.


## Durable approval storage foundation — PR #84

The merged application crate module `durable_approval_storage` adds SQLite schema v2 for bounded local session context, opaque approval snapshots, invalidation state, and unique challenge consumption. Stored approval snapshots are always marked `unverified`. Session revocation and invalidation of its stored unverified approvals are committed together; challenge consumption is unique and bound to the challenge ID saved with the approval record. Capacity limits reject new rows without eviction.

This module is intentionally not connected to `LocalSessionService`, `PlanApprovalService`, or the trusted approval coordinator. It does not authenticate an operator, verify trusted confirmation, protect the database with an OS key, authenticate persisted rows, or authorize device operations. Tests were added but have not been run locally because the implementation environment has no Rust toolchain. CI results must be reviewed before merge.

## Verified post-merge state — 2026-12-03

- Official repository: `Hamza-Messai/CleanYourPhone`; default branch `main`; the only branch visible at the verification point was `main`; no pull requests were open.
- PR #84 merged Batch #85 OS credential-store key and HMAC audit-chain foundation. The audit chain is not externally anchored and does not authenticate session/approval/challenge rows.
- PR #85 merged Batch #86 read-only live package identity collection and preflight drift checks. Emulator/device acceptance and executor integration remain outstanding.
- PR #86 merged Batch #89 deterministic knowledge export and offline signed-pack inspection. The verifier explicitly reports `rollback_unchecked`, leaves editorial trust unverified, and does not activate packs.
- PR #87 merged Batch #90 caller-fed read-only GPUI views. Shared scan orchestration, trusted interaction, localization, accessibility, and cross-platform UI acceptance remain outstanding.
- PR #88 merged the Gate B architecture boundary document only. It does not implement native authentication or trusted confirmation.
- The latest observed Actions run for main commit `33c36ff6be901cb6dfe5ca8cbfed54247f9f0c5a` was still reported `in_progress`; its formatting and strict-Clippy steps were reported as failed while the workspace test step was still running. Do not claim a green final run until GitHub reports a completed successful conclusion.
- No local commands, tests, Clippy, emulator, or device checks were run by the implementation agent.
