# Explicit Repository Refresh Hosts

## Scope

The shared application crate exposes `refresh_production_repository` as an explicit host entrypoint. It uses the compiled production root bundle and the durable SQLite trust store. Creating configuration or starting CLI/MCP does not perform network access.

## CLI

Run the refresh only when requested:

```sh
cargo run -p clean-your-phone -- repository-refresh \
  --trust-database ./data/trust.sqlite \
  --repository-url https://repo.example.org/
```

The trust database parent directory must already exist. The path is chosen by the operator; the command does not infer a per-user directory or modify filesystem permissions. The repository origin must pass the HTTPS-only client validation.

Optional relative endpoint arguments:

- `--root-rotations`: defaults to `trust/root-rotations.json`
- `--revocations`: defaults to `trust/revocations.json`
- `--repository-index`: defaults to `index.json`

## MCP

The MCP server exposes `refresh_repository_metadata`. It performs no refresh on server startup. The tool is enabled only when both required environment variables are configured:

- `CLEANYOURPHONE_TRUST_DATABASE`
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
- The CLI and MCP tool are explicit invocations; neither performs automatic startup/resume refresh yet.
- The database parent path permissions, OS key-store integration, authenticated backup, and lost-root recovery remain outstanding.
- The refresh API does not create parent directories or claim to enforce platform-specific ACLs.
