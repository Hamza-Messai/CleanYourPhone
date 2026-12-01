# Root-Key Loss and Trust Recovery Policy

Status: policy adopted for the first release; automated lost-root recovery is intentionally unsupported.

## Security decision

CleanYourPhone will not recover a lost, unavailable, or suspected-compromised sole root key through an unsigned reset, repository metadata, MCP arguments, environment variables, a community pack, or a remotely downloaded replacement key.

A signed continuity rotation is the normal lifecycle. It requires the currently trusted outgoing root and cannot recover a lost/compromised sole root.

## Recovery procedure

If the root signing key is lost or compromise is suspected:

1. Stop publishing trust metadata and pause repository refreshes. Do not attempt to accept a replacement key through the existing repository.
2. Preserve the existing trust database and local audit/evidence files as read-only incident material. Do not delete or overwrite them as an automatic repair.
3. Generate a new root key offline on a controlled machine. Keep the private key encrypted and offline; never place it in this repository, a client database, CI, chat, or a release artifact.
4. Prepare a separately reviewed application release that pins the new public root and its independently checked fingerprint. The release must clearly state whether the event was key loss or suspected compromise and define the minimum accepted trust-state version.
5. Publish the release through the project's independently authenticated release channel. Users install and verify that release through the normal software-update process.
6. Existing databases that cannot prove lineage from the new compiled root remain rejected by the production trust-store entrypoint. A future, separately reviewed migration utility may preserve an authenticated backup and require explicit operator confirmation; no automatic trust-store reset or root reconciliation is permitted.
7. Resume repository refresh only after the new release and its recovery instructions have been reviewed and distributed.

## Backup and custody

The root private key must have an encrypted offline backup under separate custody. Periodically verify that the backup can be recovered on the offline signing machine without exposing the key. Release keys remain delegated and separate from the root.

This policy does not claim to provide automated recovery, key escrow, or recovery from a compromised release channel. It deliberately prefers a stopped update path and a reviewed software release over silently replacing the trust anchor.

## Storage and startup behavior

The default trust database path is under the current user's platform data directory. The app-managed default Unix trust directory is mode 0700 and the database file is mode 0600. For a custom path, only the database file is restricted; its parent permissions are left unchanged and must be private. Windows uses the current user's APPDATA directory and inherited ACLs; this implementation does not inspect or rewrite Windows ACLs. Operators using a custom path are responsible for choosing a private per-user location.

MCP startup refresh is opt-in through CLEANYOURPHONE_REFRESH_ON_STARTUP=1. If enabled, configured trust metadata refresh completes before the server begins serving; any failure prevents server startup. Normal startup remains offline. CLI refresh remains an explicit command. There is no background daemon or OS resume scheduler in this batch.

OS key-store integration, authenticated backup, tamper-evident audit, Windows ACL verification, and durable approval/session storage remain separate security work. No Android device mutation is enabled by these storage or refresh features.
