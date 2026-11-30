# CleanYourPhone — Product and Architecture Specification

**Status:** Approved planning baseline  
**Version:** 0.1-draft  
**Date:** 2026-11-30  
**Implementation:** Not started

## 1. Vision

Build an open-source, cross-platform, local-first Android maintenance and privacy-audit system that can be operated directly by people or through AI agents. It must provide explainable findings, safe plans, explicit approval gates, controlled execution, post-action verification, and truthful recovery reporting.

CleanYourPhone is inspired by disciplined agent-oriented device-management workflows, but defines its own Rust core, MCP interface, package intelligence, security model, and community extension architecture.

## 2. Goals

1. Discover and inspect Android devices over ADB.
2. Inventory user, OEM, carrier, and system packages without assuming system packages are disposable.
3. Classify packages using traceable knowledge and contextual analysis.
4. Audit Android permissions, components, APK manifests, signing information, and known ad/analytics/tracking SDK indicators.
5. Generate a human- and machine-readable plan before any mutation.
6. Enforce approval and risk policy inside the core.
7. Execute in small, auditable batches and verify resulting device state.
8. Preserve observable state and operation history for supported rollback.
9. Enable community device profiles and data packs without allowing external data to run commands.

## 3. Initial non-goals

- Root access, system partition writes, firmware flashing, or bootloader changes.
- Automatic deletion of application data or destructive reset operations.
- RAM boosters, task killers, storage cleaners, and generalized performance claims.
- Runtime traffic interception or network MITM.
- Required Android companion application or GUI in the first release.
- Mandatory cloud services, accounts, telemetry, synchronization, or automatic report upload.

## 4. Supported environment

### Hosts
Windows, Linux, and macOS from the first release. Use official Android SDK Platform Tools as the initial ADB implementation. Encapsulate ADB behind a replaceable adapter.

### Android targets
Android 11 / API 30 and later; phones and tablets. Manufacturer and ROM differences are handled through profiles and capability detection, not assumptions based only on Android version.

### Connections
- USB ADB.
- Android Wireless Debugging pairing.
- Legacy TCP/IP ADB only as an explicit opt-in compatibility path, with strong warnings and connection cleanup.
- Multiple devices may be discovered, but every mutating session must target an explicitly selected device identity.

## 5. Workflow

1. Discover host tooling and connected devices.
2. Select a device and establish a session.
3. Collect read-only device, package, permission, and compatibility facts.
4. Resolve package intelligence from local and configured trusted sources.
5. Run deterministic analysis and produce findings with evidence and confidence.
6. Build an immutable plan containing operations, targets, risk, preconditions, expected effects, and rollback availability.
7. Require user approval. High-risk actions require separate explicit approval.
8. Re-check preconditions before each batch.
9. Execute bounded batches.
10. Verify resulting device state and record discrepancies.
11. Produce reports and recovery instructions.

The engine must reject stale plans when device identity, package version, or relevant preconditions change.

## 6. Architecture

### Logical Rust components
- Domain: typed device/package identifiers, facts, risk/confidence types, errors, and operation states.
- Device adapter: ADB discovery, sessions, command execution, parsing, capability probes.
- Inventory: installed packages, APK paths, metadata, permission and AppOps observations where supported.
- Knowledge: source registry, local packs, classifications, device-profile matching, provenance.
- Analysis: deterministic rules for dependencies, package relationships, permissions, and APK findings.
- Policy: authorization, approval, risk thresholds, capability gates, plan validation.
- Planner: explainable proposed operations and rollback metadata.
- Executor: controlled execution, batching, timeouts, idempotency, verification.
- Recovery: snapshots of observable state and supported inverse operations.
- Audit and reporting: append-only operation records and CLI/JSON/Markdown/HTML renderers.
- CLI and MCP server: adapters over shared application services.

These are logical boundaries, not a requirement to create one crate per bullet immediately. Keep the initial dependency graph small.

### Dependency direction
Domain and application services must not depend on CLI, MCP transport, a particular AI client, or device-vendor data. CLI and MCP call shared services. Tool annotations and agent prompts are supplementary, never the enforcement boundary.

### Candidate Rust ecosystem
Tokio for async runtime, Serde for serialization, Clap for CLI, and SQLite if local history/operation persistence justifies it. ADB stays replaceable. The Rust MCP SDK rmcp is a candidate, subject to review and version pinning before implementation.

## 7. Package intelligence

When observable, package records include package name/label, version, installer hints, APK paths, split membership, package type, vendor/profile, classification, rationale, confidence, risk, dependency/service signals, compatibility scope, provenance, source version, update timestamp, signature/approval state, and tested-device evidence.

Initial classifications:
- Essential
- Recommended
- Optional
- Bloatware
- Tracking / Analytics
- Carrier / OEM
- Unknown
- Dangerous

Unknown is conservative and non-actionable by default. Dynamic analysis can refine confidence and explain relationships, but cannot authorize destructive actions.

## 8. APK and privacy analysis

Static, local-first APK analysis:
- retrieve device-readable APK files through ADB where permitted;
- accept user-selected local APK files;
- support split APK sets when all required parts are available;
- inspect manifest permissions, components, SDK metadata, signing certificate information, and known embedded SDK indicators;
- match libraries against versioned and provenance-tracked signatures;
- report evidence and false-positive limitations.

The first release does not promise runtime network observation, interception of encrypted traffic, or detection of every obfuscated tracker. APKs must not be uploaded to external services.

## 9. Knowledge sources and extensions

- Bundled offline baseline.
- Official CleanYourPhone knowledge repository.
- User-configured community repositories.
- Import adapters for external package lists, such as UAD-NG, after conversion and validation.

Every record retains source identity, version, trust level, signature/validation status, timestamp, and compatibility. Data packs are declarative only: no shell commands, scripts, executable hooks, or policy overrides.

Phase one uses data-only community packs. A later reviewed plugin SDK may support executable extensions with declared permissions and isolation. No extension can override core safety.

Updates are user-initiated. Show change summaries and obtain approval before activation. Keep previous versions available for rollback.

## 10. Backup and recovery

Capture only state that can actually be observed and potentially restored: device metadata, package inventory, enabled/disabled state, readable permissions/AppOps, CleanYourPhone settings, approved plans, and operation history.

Export JSON and ZIP. Keep before/after snapshots and supported inverse operations. Label fields as observed, inferred, unavailable, or not restorable.

Do not represent ADB backup or APK copies as a complete system or app-data backup. App data and protected OEM/system state may be inaccessible or non-restorable without privileged access or app cooperation.

## 11. Interfaces

### CLI
Device discovery/selection, read-only scans, explainable reports, plan creation/inspection, approval, execution, verification, recovery, source management, and diagnostics. No destructive command may bypass policy.

### MCP
Separate read-only tools from planning, approval, and execution tools. Mutating flows require device/session identity and plan identity. Return structured findings, risk, approval state, operation IDs, and verification. The engine enforces safety even when an MCP client lacks elicitation support; provide CLI approval fallback.

### Reports
CLI, JSON, Markdown, and HTML. Include device identity, scan time, source versions, findings, confidence, risk, proposed changes, approvals, operations, verification, and recovery limits.

## 12. Privacy and security requirements

- No telemetry, accounts, or automatic uploads.
- Local reports/backups remain under user control.
- Never log ADB pairing secrets or private keys.
- Treat device output, APK content, filenames, and community data as untrusted.
- Use structured argument passing; do not interpolate untrusted values into shell commands.
- Validate paths, schemas, sizes, and operation arguments.
- Maintain an audit record for approvals and mutations.
- Plan CI for dependency auditing, secret scanning, static analysis, and release integrity.

## 13. Localization and distribution

English is the canonical technical language; Arabic and French are planned user-facing translations. Use translation keys, locale-aware output, and RTL handling for Arabic.

Initial distribution uses standalone per-platform binaries and portable bundles where feasible. Package manager integration and graphical installers are later work.

## 14. First usable release acceptance

- Detect ADB and provide actionable host setup diagnostics.
- Identify and explicitly select a target device; prevent ambiguous multi-device mutations.
- Scan all visible installed packages without modifying the device.
- Produce source-attributed classifications; unknown packages are non-actionable by default.
- Build plans with exact targets, evidence, rationale, risk, expected effects, and rollback limits.
- Require engine-enforced approval for every mutation; high-risk changes require separate approval.
- Revalidate preconditions before execution.
- Execute bounded batches and verify the final state.
- Export snapshots and operation records; state precisely what cannot be restored.
- Test emulator profiles and documented real devices, initially including the Redmi Note 9S target.
- Keep CLI and MCP on shared application services.

## 15. Technical validation before implementation

Verify ADB behavior across API/OEM versions; permission and AppOps observability; disable/uninstall behavior; APK split extraction limits; signing and key rotation for knowledge packs; MCP approval UX across clients; SQLite necessity; Windows USB driver diagnostics; and cross-platform release signing.
