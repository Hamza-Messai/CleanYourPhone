# CleanYourPhone

**An open-source, agent-first Android debloating and privacy-audit toolkit.**

CleanYourPhone helps users inspect Android devices, understand installed packages and privacy exposure, and prepare explainable cleanup proposals. Trusted approval, execution, and verification are being developed; proposals cannot currently change a device.

> **Project status — Phase 4: Safe Execution and Recovery (foundation only).** Read-only device inspection and local APK analysis are implemented. The application library now contains trusted-approval contracts, read-only preflight/revalidation, and a bounded audit log. **No device-changing command or executor exists; cleanup proposals remain non-executable.**

## Principles

- Agent-first, not agent-only: CLI and MCP are first-class interfaces; CLI remains useful without an AI agent.
- Desktop-first: Windows, Linux, and macOS hosts manage Android phones and tablets through official Android Platform Tools.
- Rust-first: a reusable core owns discovery, policy enforcement, planning, execution, recovery, and audit records.
- Plan → Approval → Execute: the engine, not the agent prompt, enforces approvals and safety policy.
- Local-first privacy: no telemetry, accounts, automatic uploads, or mandatory cloud services.
- Community-extensible knowledge: device profiles and package intelligence evolve independently from core code.

## Initial support target

- Android 11 / API 30 and later.
- Android phones and tablets.
- Windows, Linux, and macOS hosts.
- USB ADB and Android Wireless Debugging pairing; legacy TCP/IP ADB remains a later opt-in capability.
- Debloating and privacy auditing. Storage cleanup and performance tools are out of scope initially.
- No Root requirement, system-partition changes, automatic app-data deletion, or required Android companion app.

## Quick start

Install Rust (stable) and Android SDK Platform Tools. For APK analysis, install Android SDK Build Tools (`aapt` and `apksigner`). Run from the repository root:

```sh
cargo run -p clean-your-phone -- doctor
cargo run -p clean-your-phone -- devices
cargo run -p clean-your-phone -- repository-refresh --trust-database ./data/trust.sqlite --repository-url https://repo.example.org/
cargo run -p clean-your-phone -- packages --serial <DEVICE_SERIAL>
cargo run -p clean-your-phone -- analyze --serial <DEVICE_SERIAL>
```

`repository-refresh` is an explicit network operation for signed trust metadata. It requires a user-selected SQLite trust database path and an HTTPS repository origin; optional relative endpoints default to `trust/root-rotations.json`, `trust/revocations.json`, and `index.json`. The command uses the pinned production root, applies root rotations before revocations and the repository index, and never activates knowledge packs. The default app-managed Unix trust directory/file use 0700/0600; Windows uses APPDATA inherited ACLs without verification. For a custom path, the database file is restricted on Unix but the parent directory's permissions are left unchanged—choose a private directory. Ordinary CLI commands do not perform network refreshes automatically.

The trust-store/application API now supports persistent community-source registration, signature-verified pack staging, explicit digest-bound review, activation/deactivation, and rollback to a previously reviewed version. It stores lifecycle state in SQLite schema v9 and rechecks signatures, expiry, source revocation, and revocation-snapshot freshness before loading active packs. This lifecycle is not exposed as a CLI or MCP tool yet; current analysis continues to use the bundled baseline only. See `docs/KNOWLEDGE_LIFECYCLE.md`.

Select a device explicitly using the serial reported by `devices`. Add `--json` for machine-readable output or `--adb-path <PATH>` to select ADB. These commands inspect only; they do not clean or modify the phone.

## Current Rust workspace

- **clean-your-phone-core:** validated device/package models, read-only backend contracts, risk tiers, and centralized safety decisions.
- **clean-your-phone-app:** shared inspection, package intelligence, permission privacy findings, deterministic analysis, dependency signals, non-executable cleanup plans, and process-local plan approval records with SHA-256 plan binding.
- **clean-your-phone-apk:** bounded local `aapt dump badging`, `aapt dump xmltree`, and `apksigner verify --print-certs` execution; manifest metadata, component inventory, and signing-certificate fingerprints; no APK upload or device interaction.
- **clean-your-phone-knowledge:** versioned data-only package intelligence, device profiles, compatibility scopes, provenance, confidence, risk, and a conservative bundled baseline.
- **clean-your-phone-adb:** bounded, read-only adapter for official ADB, device build-property queries, package inventory, and package permission diagnostics.
- **clean-your-phone:** CLI host diagnostics, device listing, device-property inspection, package inventory, and permission inspection.
- **clean-your-phone-mcp:** stdio MCP server exposing read-only device, property, and package inspection tools.

### CLI

From the repository root:

```sh
cargo run -p clean-your-phone -- doctor
cargo run -p clean-your-phone -- devices
cargo run -p clean-your-phone -- device-info --serial <DEVICE_SERIAL>
cargo run -p clean-your-phone -- packages --serial <DEVICE_SERIAL>
cargo run -p clean-your-phone -- permissions --serial <DEVICE_SERIAL> --package <PACKAGE_NAME>
cargo run -p clean-your-phone -- appops --serial <DEVICE_SERIAL> --package <PACKAGE_NAME>
cargo run -p clean-your-phone -- apk-metadata --apk <LOCAL_APK_PATH> --aapt-path <AAPT_PATH>
cargo run -p clean-your-phone -- apk-set-inspect --archive <LOCAL_FILE.apks>
cargo run -p clean-your-phone -- apk-signature --apk <LOCAL_APK_PATH> --apksigner-path <APKSIGNER_PATH>
cargo run -p clean-your-phone -- apk-components --apk <LOCAL_APK_PATH> --aapt-path <AAPT_PATH>
cargo run -p clean-your-phone -- apk-sdk-analysis --apk <LOCAL_APK_PATH> --aapt-path <AAPT_PATH>
cargo run -p clean-your-phone -- apk-trackers --apk <LOCAL_APK_PATH> --aapt-path <AAPT_PATH>
cargo run -p clean-your-phone -- apk-report --apk <LOCAL_APK_PATH> --aapt-path <AAPT_PATH> --apksigner-path <APKSIGNER_PATH> --format html --output privacy-report.html
cargo run -p clean-your-phone -- apk-device-analyze --serial <SERIAL> --package <PACKAGE> --destination ./device-apks --aapt-path <AAPT_PATH>
cargo run -p clean-your-phone -- analyze --serial <DEVICE_SERIAL>
```

Pass `--json` for machine-readable output or `--adb-path <PATH>` to select a specific ADB executable. Device information is limited to an allow-list of Android build/product properties. Package inventory uses the read-only package listing query. The `permissions` command uses `dumpsys package` for one validated package identifier and reports requested/grant state plus local capability sensitivity. Its built-in rules include common personal-data, device, special-access, Android Privacy Sandbox advertising, UWB ranging, and typed foreground-service permissions, but are not an exhaustive Android permission database; unknown permissions remain unclassified. Permission declarations and special-access declarations do not prove effective runtime access or actual app behavior. The `appops` command uses the read-only package-scoped `cmd appops get` query and preserves reported modes, including unfamiliar values; modes are policy observations, not proof of actual access. `apk-metadata` reads a user-selected local APK with Android SDK Build Tools `aapt`, extracting package/version, SDK indicators, launchable activity, requested manifest permissions, native ABIs, and declared/implied hardware or software features. Feature declarations include explicit required/optional entries, permission-implied entries, and OpenGL ES metadata; they do not prove hardware presence or runtime availability. It does not execute APK code, access a device, or upload the file; use trusted, updated `aapt` and `apksigner` because APK files are untrusted parser input. `apk-signature` verifies the APK and reports signer certificate fingerprints; a fingerprint alone does not establish publisher trust. `apk-components` inventories activities, activity aliases, services, receivers, and providers, including explicitly declared exported/enabled flags, permissions, and intent-filter presence. Missing exported/enabled declarations remain unknown; the inventory also records explicit application-level debuggable, backup, cleartext-traffic, test-only, legacy-storage, and network-security-config declarations without inferring defaults. `apk-sdk-analysis` maps numeric min/target SDK values to known Android releases and reports limited compatibility observations against the project's API 30 baseline, including legacy runtime-permission and background-execution compatibility. Unknown or preview SDK values remain unknown; these observations are not vulnerability findings. `apk-trackers` matches a versioned, deliberately small catalog of exact SDK component names (advertising, analytics, and attribution) from the local manifest. Results include the matched component as evidence; they are partial indicators, not proof of SDK activity or data transmission. A clean result does not mean the APK is tracker-free. `apk-report` consolidates metadata, requested permissions with the project's existing sensitivity/domain labels, features, signature verification, component inventory, exported-component exposure observations, SDK compatibility observations, and tracker indicators into one report. Use `--format markdown|json|html` to select the format (`--json` remains a backward-compatible JSON option); HTML is a self-contained, offline document with escaped untrusted APK values. Use `--output <PATH>` to save the selected format locally. Exported-component observations preserve unknown declarations and distinguish component-level permission declarations from cases where application-level permission inheritance was not evaluated; they are not vulnerability verdicts. APK-only permission findings always preserve grant state as unknown and do not infer runtime access. The report omits the source APK path and clearly states analysis limitations. For a connected device, `apk-device-analyze` first extracts the selected package's APK splits into a new host directory using the bounded read-only transfer path, then analyzes that directory with local `aapt`. It returns both extraction metadata and per-split manifest analysis; if analysis fails after extraction, the host files are retained and the error identifies the extracted location. The device is never modified. The MCP server also exposes `extract_and_analyze_package_apks` with the same workflow; supply `serial`, `package`, `destination`, and optionally `aapt_path`.

The `PlanApprovalService` and trusted pre-execution guard are library foundations, not CLI/MCP approval or execution commands. The trusted public approval flow requires opaque authentication and human-confirmation evidence, binds approval to the complete serialized plan (SHA-256) and selected device, and validates identity, session, validity window, and invalidation. No production evidence provider is included. Its process-local registry defaults to a maximum of 1,024 records and can be configured with a non-zero capacity. It rejects malformed or duplicate package targets and out-of-range confidence/classification values before recording. It rejects new records when full and does not evict expired or invalidated records. Records disappear on exit. They do not make a plan executable, and no device mutation path consumes them yet.

### MCP server

Run the stdio server with:

```sh
cargo run -p clean-your-phone-mcp
```

The server exposes `list_devices`, `inspect_device`, `list_installed_packages`, `inspect_package_permissions`, `inspect_package_app_ops`, `analyze_device_packages`, and the explicitly invoked `refresh_repository_metadata` tool. The refresh tool requires `CLEANYOURPHONE_REPOSITORY_URL`; `CLEANYOURPHONE_TRUST_DATABASE` is optional and defaults to the platform per-user trust database path. Optional endpoint variables are `CLEANYOURPHONE_ROOT_ROTATIONS_PATH`, `CLEANYOURPHONE_REVOCATIONS_PATH`, and `CLEANYOURPHONE_REPOSITORY_INDEX_PATH` (defaults: `trust/root-rotations.json`, `trust/revocations.json`, `index.json`). Startup refresh is opt-in via `CLEANYOURPHONE_REFRESH_ON_STARTUP=1` and fails closed before serving if refresh fails. Normal startup remains offline. It never activates knowledge packs. The analysis tool returns a read-only report and a non-executable proposal. Set `CLEANYOURPHONE_ADB` to use a specific ADB executable. MCP tool results provide structured JSON. Protocol messages use stdout; diagnostics must use stderr.

### Manual quality checks

Run these locally when reviewing Rust changes:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
```

Automatic GitHub Actions triggers are disabled by owner direction; .github/workflows/rust-validation.yml is available for manual workflow_dispatch only. Before opening a PR, run local validation with Rust 1.100.0: cargo +1.100.0 fmt --all -- --check, cargo +1.100.0 clippy --workspace --all-targets -- -D warnings, and cargo +1.100.0 test --workspace --all-targets.

## Safety boundary

The current code has no device mutation API or executor. Package listing, property inspection, intelligence analysis, and permission inspection are read-only. Generated cleanup proposals are explicitly non-executable and require later engine-enforced approval and precondition revalidation. The central policy classifies future operations by risk and distinguishes read-only actions, changes requiring explicit approval, and prohibited actions. A policy decision requiring approval is not an approval token and does not authorize execution.

The trusted pre-execution audit records count-only capture and per-batch revalidation outcomes. Its in-memory log is bounded (10,000 events by default), rejects writes at capacity without eviction, and the guard fails closed if an audit append fails. It omits serials, package names, plan contents, challenge identifiers, and credentials. The log is volatile and not tamper-evident.

Unknown packages must never be presumed safe. Future plans must explain evidence, confidence, compatibility, risk, expected effect, and rollback availability. The project does not promise that app data or every system setting can be backed up or restored.

## Documentation

- [Product and architecture specification](docs/PROJECT_SPECIFICATION.md)
- [Accepted product decisions](docs/DECISIONS.md)
- [Safety model](docs/SAFETY_MODEL.md)
- [Roadmap](docs/ROADMAP.md)
- [Implementation status](docs/IMPLEMENTATION_STATUS.md)
- [Agent instructions](AGENTS.md)
- [Agent task entry point](PROMPT.md)
- [Security policy](SECURITY.md)
- [العربية](README.ar.md)

## License and community

Apache License 2.0. Community data-only device profiles and package knowledge packs are the first extension mechanism. Future executable plugins require a reviewed SDK and cannot override core safety policy.
