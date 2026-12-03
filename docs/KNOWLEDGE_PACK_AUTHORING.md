# Knowledge Pack Authoring and Community Contribution

Status: authoring workflow and first offline validation utilities. This document does not grant trust or enable device changes.

## Safety boundary

Knowledge packs are data-only inputs to the resolver. They must never contain executable scripts, shell commands, hooks, policy overrides, credentials, private keys, or instructions for the application to execute. A schema-valid pack is still untrusted and may be inaccurate or unsafe.

The current authoring CLI validates the existing schema, computes a digest of the exact bytes, and provides a deterministic schema-normalized JSON export. It does not verify a release signature, check current revocations, register a source, record reviewer approval, activate a pack, or authorize a cleanup operation.

## Pack format

A pack is UTF-8 JSON using the current `KnowledgePack` schema (schema version 1). It contains:

- `schema_version`
- `pack_id` and `pack_version`
- `source` metadata
- optional `profiles` and `packages` arrays

Use stable lowercase slug identifiers for source, pack, and profile IDs. Package records must use valid Android package identifiers and unique package names within a pack. Device profile IDs must be unique within a pack. Keep compatibility scopes narrow and evidence references specific.

The parser normalizes imported source/evidence trust and validation labels. Do not attempt to self-assert `official_reviewed`, `community_reviewed`, signature validity, or activation in pack JSON.

## Offline CLI

Run from the repository root:

```powershell
cargo run -p clean-your-phone-knowledge --bin knowledge-pack -- validate path\to\pack.json
cargo run -p clean-your-phone-knowledge --bin knowledge-pack -- digest path\to\pack.json
```

The commands are host-only and do not invoke ADB or access Android devices.

- `validate` parses and validates the pack against the current schema, then prints a JSON summary with counts and the exact payload SHA-256. The status is `schema_valid_untrusted`.
- `digest` prints the byte count and SHA-256 of the exact file bytes. Formatting or line-ending changes produce a different digest.
- Inputs larger than 16 MiB are rejected.
- `build` sorts set-like records and their set-like fields deterministically, normalizes imported trust/provenance to untrusted schema-valid values, writes a trailing LF, and creates a new output file without overwriting an existing file. Its status is `canonical_export_untrusted`.
- `build` output remains data-only and unsigned. It is not registered, reviewed, activated, or executable.
- The commands do not rewrite input files.

A successful schema validation is not signature verification or editorial approval.

## Contributor review checklist

Before proposing a pack:

1. Confirm each package classification and risk claim from reliable, package-specific evidence.
2. Include source URLs or stable references, observation date, Android API range, manufacturer/device scope, and limitations where applicable.
3. Prefer exact package names and explicit compatibility ranges; avoid broad guesses and wildcard behavior.
4. Keep uncertain claims unknown or conservative. Do not mark a package actionable based only on a name or popularity.
5. Avoid duplicate package/profile records and ensure every evidence reference identifies the claim it supports.
6. Run `validate` and `digest`; include the CLI output and digest in the contribution description.
7. Request independent review. A contributor's signature or schema-valid status is not a reviewer decision.
8. Keep the payload data-only; reviewers must reject executable content or policy override attempts.

## Release and review status

The existing signed repository pipeline remains authoritative for publisher identity, signed manifest binding, sequence anti-rollback, revocation freshness, and explicit reviewed activation. Never place private signing keys in the repository, pack files, issues, pull requests, or ChatGPT.

The following parts of the broader #89 batch remain future work after this initial CLI slice: deterministic pack build/export, offline release signing with protected key handling, source-registry/review workflow integration, review metadata tooling, OEM/ROM evidence expansion, and end-to-end contributor automation. Until those are implemented and reviewed, maintainers must use the existing documented release process and trust-store APIs; this CLI is not a release signer.

## Offline signed-pack verification

The `verify-signed` command verifies exact pack bytes against a signed manifest using the compiled production root and an explicit offline trust bundle:

- The trust bundle is JSON with optional `root_rotations`, `release_key_rotations`, and `key_revocations` arrays. Every statement must pass the existing root-authorized signature checks.
- The source-revocation input must be a fresh root-signed snapshot (maximum 24-hour validity). Its signatures and statements are all verified before the pack can receive a successful report.
- The command checks exact payload SHA-256, source/pack/version binding, release-key validity, signature, manifest expiry, and minimum client version.
- A successful result reports `signature_verified_source_revocation_checked_rollback_unchecked`. It is **not** an anti-rollback decision because this host-only tool has no trusted persistent high-water mark. Do not use it as an activation gate.
- The report explicitly keeps editorial trust `unverified` and `activated=false`. It does not register a source, store trust state, or authorize a cleanup operation.
- Input files are read-only. Pack input is bounded to 16 MiB and each trust metadata input to 4 MiB.

Example empty trust bundle when no rotations or key revocations have occurred:

```json
{
  "root_rotations": [],
  "release_key_rotations": [],
  "key_revocations": []
}
```

The caller must obtain the trust bundle and the latest source-revocation snapshot from the reviewed distribution process. A successful offline check does not prove the snapshot is the latest available one and does not replace the application's durable repository-refresh and anti-rollback service. The tool uses the host wall clock for expiry checks and does not maintain a monotonic clock checkpoint.
