# Local Development Checks

This repository uses local Rust validation. GitHub Actions / CI workflows are intentionally not required for the current workflow.

## Standard validation sequence

Run from the workspace root after pulling the branch:

```powershell
cargo fmt --all
cargo fmt --all -- --check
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

The first Windows validation run after GPUI integration was followed by a second run after PR #78 was merged. The second report records:
- `cargo fmt --all -- --check`: reported newline-style and formatting differences before `cargo fmt --all` was run. The formatter command completed, but the check was not repeated afterward, so formatting is not yet confirmed clean.
- Desktop and workspace checks: blocked in `clean-your-phone-app` by the missing direct `serde` dependency, a missing boolean argument in the second trust-database preparation call, and a `Debug` derive requirement. The workspace test build additionally found a missing `ApkComponent` test import.
- Trust-store tests: referenced a missing verified-cache accessor and a stale root-anchor helper name; one test also omitted the `SignedPackManifest` import.
- Clippy: additionally reported two high-arity trust-store APIs, redundant closures, and unnecessary mutable test database bindings.

PR #79 is the validation follow-up for these newly reported issues. Its changes must be checked locally with the full sequence above. Do not treat the workspace as green until the formatter check, desktop/workspace checks, all-target tests, and strict Clippy all complete successfully on the same commit.
