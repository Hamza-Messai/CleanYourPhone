# CleanYourPhone — Agent Instructions

## Mission and stage

Develop CleanYourPhone according to the approved specifications. The repository is currently in specification/planning stage unless the user explicitly authorizes implementation.

## Read first

1. README.md
2. docs/PROJECT_SPECIFICATION.md
3. docs/DECISIONS.md
4. docs/SAFETY_MODEL.md
5. docs/ROADMAP.md

Read relevant module specifications and tests for each task.

## Non-negotiable safety rules

- Never run device-mutating commands without a user-approved plan and engine-enforced approval.
- Never infer consent from an AI prompt, tool call, plan generation, or unrelated prior approval.
- Never disable or uninstall a package merely because one source calls it bloatware.
- Unknown packages remain non-actionable by default.
- Never run root commands, modify system partitions, flash firmware, or delete application data in the initial scope.
- Never execute commands, scripts, or hooks from community data packs.
- Never enable legacy TCP/IP ADB automatically.
- Never claim a backup or rollback restores data or settings that were not captured and proven restorable.
- Use official ADB Platform Tools initially, behind a replaceable adapter.
- Revalidate device identity, package version, capabilities, and preconditions before mutation.

## Development constraints

- Rust-first core; CLI and MCP use shared application services.
- Keep device profiles, package intelligence, and community data independent from core policy.
- Keep CLI useful without an AI agent.
- MCP annotations are not a security boundary.
- No mandatory network, account, telemetry, or cloud dependency.
- GUI comes later and reuses the same engine.
- Support Android 11/API 30+, phones/tablets, and Windows/Linux/macOS hosts.
- English is the canonical technical language; maintain Arabic and French user-facing localization.
- Check dependency maintenance, license, security, and compatibility before adding crates.
- Do not guess Android/OEM behavior; test it, cite upstream documentation, or label uncertainty.

## Working protocol

1. Identify the requested outcome and scope.
2. Inspect repository and branch before editing.
3. For research/planning tasks, do not modify files unless explicitly requested.
4. Make the smallest coherent change.
5. Add/update tests and documentation.
6. Run formatting, linting, and relevant tests.
7. Report exact files changed, commands run, results, and unresolved risks.
8. Never claim tests passed if they were not run.

## Device operation workflow

Discover → Inspect → Analyze → Plan → Explain → Request approval → Revalidate → Execute small batches → Verify → Report.

Stop on unexpected output, unsupported operation, changed precondition, disconnect, or partial failure. Do not improvise a more destructive workaround.
