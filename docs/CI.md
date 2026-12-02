# Continuous Integration

The repository runs the initial Rust workspace validation workflow on GitHub Actions using
`windows-latest`, matching the primary local development environment.

The workflow runs for pull requests, pushes to `main`, and manual dispatch:

1. `cargo +1.100.0 fmt --all -- --check`
2. `cargo +1.100.0 test --workspace --all-targets`
3. `cargo +1.100.0 clippy --workspace --all-targets -- -D warnings`

Rust 1.100.0 is pinned so rustfmt behavior is reproducible across local and hosted runs.
`.gitattributes` enforces LF line endings for Rust source and project text files, including
on Windows checkouts.

## Local Git hooks

Install [Lefthook](https://github.com/evilmartians/lefthook) using your preferred package manager,
then enable the repository hooks once:

```powershell
lefthook install
```

The committed `lefthook.yml` runs formatting and staged-diff checks before commits, then runs
the same pinned formatting check, workspace tests, and strict Clippy before pushes. Both hooks use Rust 1.100.0 so local checks and CI use the same formatter and compiler. To invoke either hook manually, use
`lefthook run pre-commit` or `lefthook run pre-push`.

The local validation sequence remains broader and should additionally include:

```powershell
cargo check -p clean-your-phone-desktop
cargo check --workspace --all-targets
```

CI is a quality gate only. It does not connect to Android devices or run device-changing
operations. No workflow result is considered successful until every required job completes.
