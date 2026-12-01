# Explicit Repository Refresh Hosts

## Scope

The shared application crate exposes `refresh_production_repository` as a host entrypoint. It uses the compiled production root bundle and durable SQLite trust store. The default database path is under the current user's platform data directory; the app-managed Unix trust directory/file are restricted to 0700/0600 and symlink database targets/direct parent directories are rejected. Windows uses APPDATA and inherited ACLs, which this implementation does not inspect or rewrite. For a custom path, the Unix database file is mode 0600 but its parent permissions are not changed; operators must choose a private parent.

## CLI

Run the refresh only when requested:

```sh
cargo run -p clean-your-phone -- repository-refresh \
  --trust-database ./data/trust.sqlite \
  --repository-url https://repo.example.org/
```

The trust database parent directory is created as needed. The app-managed default directory receives restrictive Unix permissions; custom parent permissions are not changed. The repository origin must pass HTTPS-only client validation.

Optional relative endpoint arguments:

- `--root-rotations`: defaults to `trust/root-rotations.json`
- `--revocations`: defaults to `trust/revocations.json`
- `--repository-index`: defaults to `index.json`

## MCP

The MCP server exposes `refresh_repository_metadata`. It performs no refresh at startup by default. If `CLEANYOURPHONE_REFRESH_ON_STARTUP=1` is set, startup refresh is attempted before the MCP protocol begins; failure prevents the server from starting. The tool and startup refresh require the HTTPS repository URL. The trust database path may be configured or uses the platform per-user default.

- `CLEANYOURPHONE_TRUST_DATABASE` (optional; platform per-user default when absent)
- `CLEANYOURPHONE_REPOSITORY_URL`

Optional endpoint environment variables:

- `CLEANYOURPHONE_ROOT_ROTATIONS_PATH`
- `CLEANYOURPHONE_REVOCATIONS_PATH`
- `CLEANYOURPHONE_REPOSITORY_INDEX_PATH`

These endpoint variables use the same defaults as the CLI when absent. The environment is controlled by the MCP host/operator; tool arguments cannot choose arbitrary database paths or repository URLs.

## Ordering and failure behavior

Every explicit refresh applies root rotations first, then refreshes signed revocation metadata when due, then refreshes the root-signed repository index when due. Exact previously accepted root rotations are idempotent. A conflicting statement fails closed. Failure at any stage stops later refresh stages. The command/tool reports newly applied rotations and which metadata streams were refreshed.

## Security and limitations

- The transport accepts HTTPS origins only and disables redirects.
- The production trust store validates the compiled root and persisted signed rotation lineage.
- No private signing key is read, requested, or stored.
- No knowledge payload is activated and no Android device command is executed.
- CLI refresh remains an explicit command. MCP startup refresh is opt-in and fail-closed; there is no background daemon or OS resume scheduler.
- Unix default storage permissions are restricted; custom parent directories are not chmodded. Windows relies on inherited APPDATA ACLs without validation. OS key-store integration, authenticated backup, tamper-evident audit, and automated lost-root recovery remain outstanding. See `docs/ROOT_RECOVERY_POLICY.md`.
- The shared runtime creates/prepares the configured database parent and restricts Unix permissions. It does not verify Windows ACLs or protect a custom path's ancestors against every possible filesystem race.
