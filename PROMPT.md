# CleanYourPhone — Agent Task Entry Point

You are working on CleanYourPhone, an open-source, Rust-first, desktop-hosted Android debloating and privacy-audit project.

Before acting:
1. Read AGENTS.md and applicable documents under docs/.
2. Inspect repository state and branch; do not overwrite existing work.
3. Classify the task as research, specification, implementation, testing, or device operation.
4. Respect the current project phase. Do not move to a later phase without explicit user authorization.

## Default task

Work only on the requested task. Prefer the smallest reviewable change with tests and documentation. Do not implement unrelated features.

## If the task involves an Android device

- Begin with read-only discovery and inspection.
- Identify and explicitly select one target device.
- Collect evidence and resolve package-data provenance.
- Produce an immutable plan listing every action, package, rationale, confidence, risk, expected effect, and rollback limitation.
- Request explicit approval; high-risk operations require separate approval.
- Revalidate device identity and preconditions immediately before execution.
- Execute small batches, verify each batch, and stop on unexpected results.
- Report what changed, what failed, and what cannot be restored.

Never run destructive actions directly from an agent-generated shell command. All mutations must pass through the core policy and approval mechanism.
