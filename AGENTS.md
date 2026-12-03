# CleanYourPhone — Agent Instructions

## Mission and active stage

Develop CleanYourPhone according to the approved specifications. The active implementation stage is **Phase 4 — Safe Execution and Recovery (local identity/session lifecycle, trusted approval evidence orchestration, process-local approval foundation; no execution path)**. Device-facing operations remain read-only; approval orchestration records intent only.

## Read first

1. README.md
2. docs/PROJECT_SPECIFICATION.md
3. docs/DECISIONS.md
4. docs/SAFETY_MODEL.md
5. docs/ROADMAP.md

Read relevant module specifications and tests for each task.

## Non-negotiable safety rules

- Never execute an ADB command against a real Android device during development, validation, or testing unless the user separately and explicitly asks for that device interaction.
- The user has authorized Rust code development but has not authorized device operations. Keep all development checks offline and host-only.
- Do not add or invoke install, uninstall, disable, enable, reboot, permission mutation, data reset, or other device-changing commands in Phase 3. Permission work is inspection-only; plans are proposals and no executor exists.
- Unknown packages remain non-actionable by default.
- Never run root commands, modify system partitions, flash firmware, or delete application data in the initial scope.
- Never execute commands, scripts, or hooks from community data packs.
- Never enable legacy TCP/IP ADB automatically.
- Never claim a backup or rollback restores data or settings that were not captured and proven restorable.
- Use official ADB Platform Tools initially, behind a replaceable adapter.
- Pass process arguments separately; never interpolate untrusted values into a shell command string.
- Keep ADB output parsing bounded and treat device output as untrusted.

## Development constraints

- Rust-first core; CLI and MCP use the same read-only inspection and analysis application services.
- Keep device profiles, package intelligence, and community data independent from core policy.
- Keep CLI useful without an AI agent.
- MCP annotations are not a security boundary.
- No mandatory network, account, telemetry, or cloud dependency.
- GUI comes later and reuses the same engine.
- Support Android 11/API 30+, phones/tablets, and Windows/Linux/macOS hosts.
- English is the canonical technical language; maintain Arabic and French user-facing localization.
- Check dependency maintenance, license, security, and compatibility before adding crates.
- Do not guess Android/OEM behavior; test host-side parsers with fixtures, consult upstream docs, or label uncertainty.

## Working protocol

1. Identify the requested outcome and scope.
2. Inspect repository and branch before editing.
3. Make the smallest coherent change.
4. Add/update tests and documentation.
5. Use the workspace aliases `cargo fmt-check`, `cargo check-workspace`, `cargo test-workspace`, and `cargo clippy-workspace` where the Rust toolchain is available; checks must remain host-only.
6. Never execute ADB against a physical device as part of routine checks.
7. Report exact files changed, commands run, results, and unresolved risks.
8. Never claim tests passed if they were not run.

## Later device workflow

Discover → Inspect → Analyze → Plan → Explain → Request approval → Revalidate → Execute small batches → Verify → Report.

Package intelligence, read-only privacy/APK analysis, and non-executable plan generation are implemented. The process-local approval registry is bounded and binds each approval to the exact plan, device, local operator ID, and session ID. `PlanApprovalService` owns the session registry used for recording and validation, so callers cannot replace it per call; cloned service handles share revocation state. This remains contextual attribution, not authentication or proof of human confirmation. Opaque provider contracts and an application-layer orchestration seam now exist, but no production authentication or human-confirmation provider is implemented. A read-only preflight snapshot can recheck device/build identity and target package observations, but does not replace trusted approval validation and is not consumed by an executor. Durable approvals, device-changing execution, verification, and recovery are not implemented. Do not improvise a device-mutating workaround.

## Markdown documentation synchronization (mandatory)

Documentation is part of every implementation change. Before completing a PR, review and update the relevant Markdown in the same branch:

- `docs/IMPLEMENTATION_STATUS.md` is the canonical implemented/not-implemented status.
- `docs/ROADMAP.md` is the canonical forward plan and phase ordering.
- `docs/SECURITY_READINESS_CHECKLIST.md` tracks security gates, acceptance criteria, and residual risks.
- Update domain-specific docs when their APIs, data formats, behavior, limits, or security boundaries change.
- Update `README.md` and `README.ar.md` when user-visible commands, setup, capabilities, supported platforms, or limitations change.
- Update this file when repository-wide engineering or safety rules change.

Never mark an interface or design foundation as a completed production capability. State exactly which checks were run and which were not. Every PR must include a **Documentation sync** section listing updated Markdown files or explaining why no update is needed. See [docs/REMAINING_WORK_BATCHES.md](docs/REMAINING_WORK_BATCHES.md) for the ordered post-PR #57 batch plan.

CI automatic triggers are disabled by owner direction (2026-12-03); .github/workflows/rust-validation.yml is manual workflow_dispatch only. Before opening any PR, run local validation: cargo +1.100.0 fmt --all -- --check, cargo +1.100.0 clippy --workspace --all-targets -- -D warnings, cargo +1.100.0 test --workspace --all-targets; fix failures before pushing. No real-device ADB operations without explicit owner approval.


## Rust formatting discipline (mandatory for every Rust change)

- Use the repository-pinned Rust toolchain **1.100.0** with the installed `rustfmt` component; formatting is defined by the root `rustfmt.toml`.
- Before staging or pushing any Rust edit, run `cargo +1.100.0 fmt --all` to apply formatting to the workspace.
- Then run `cargo +1.100.0 fmt --all -- --check` and require exit code 0. Never rely on visual/manual line wrapping or a previous PR's formatting result.
- After any later Rust edit, repeat both commands. Formatting is not considered complete until the final diff has passed the check.
- If the local formatter is unavailable, stop before pushing; install the pinned toolchain/component or use an approved formatter environment. Do not submit unformatted Rust and defer this predictable failure to CI.
- Review the formatted diff for unintended changes, then run strict Clippy and workspace tests. Report each check separately and accurately.
