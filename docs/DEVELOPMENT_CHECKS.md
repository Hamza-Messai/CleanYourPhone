# Local Development Checks

This repository uses local Rust validation. GitHub Actions / CI workflows are intentionally not required for the current workflow.

## Standard validation sequence

Run from the workspace root after pulling the branch:

```powershell
cargo fmt --all -- --check
cargo fmt --all
cargo check -p clean-your-phone-desktop
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
```

- The first formatter command is a non-mutating check.
- The second formatter command applies the repository's configured formatting. Review the resulting diff before committing it.
- Desktop checking verifies the GPUI dependency and desktop crate first.
- Workspace check/test commands include every workspace target.
- Clippy runs with warnings treated as errors. Fix actionable findings rather than disabling workspace lints broadly.

## Dependency reproducibility

- Keep the root `Cargo.lock` committed; it records the complete resolved dependency graph, including GPUI Kit's transitive dependencies.
- Keep `gpui-kit` pinned to the reviewed exact version in the desktop crate.
- Update dependency versions and `Cargo.lock` together in a reviewed change.

## Reporting results

Report each command independently as passed, failed, or not run. A later command may fail because an earlier compile error prevented it from reaching the target crate; do not describe that as a test failure in the target logic.

The first Windows validation run after GPUI integration reported:
- `cargo fmt --all -- --check`: passed.
- `cargo fmt --all`: completed.
- Desktop/workspace check and tests: blocked by invalid `EvidenceReference` field access in the trust store; workspace checking also found an uninferred ADB extraction vector type.
- Clippy with `-D warnings`: blocked by the ADB compile error and reported additional findings in the knowledge and APK crates.

PR #78 addresses the diagnostics visible in that report. It has not been validated by a subsequent local run yet. Re-run the complete sequence after pulling the updated branch and record the new output before treating the workspace as green.
