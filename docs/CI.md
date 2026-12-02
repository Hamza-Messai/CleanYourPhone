# Continuous Integration

The repository runs the initial Rust workspace validation workflow on GitHub Actions using
`windows-latest`, matching the primary local development environment.

The workflow runs for pull requests, pushes to `main`, and manual dispatch:

1. `cargo fmt --all -- --check`
2. `cargo test --workspace --all-targets`
3. `cargo clippy --workspace --all-targets -- -D warnings`

Rust 1.100.0 is pinned so rustfmt behavior is reproducible across local and hosted runs.
`.gitattributes` enforces LF line endings for Rust source and project text files, including
on Windows checkouts.

The local validation sequence remains broader and should additionally include:

```powershell
cargo check -p clean-your-phone-desktop
cargo check --workspace --all-targets
```

CI is a quality gate only. It does not connect to Android devices or run device-changing
operations. No workflow result is considered successful until every required job completes.
