# Knowledge Schema v1

CleanYourPhone knowledge is declarative data. It may describe package classifications, device profile matching, compatibility, dependency/service signals, and provenance. It must never contain shell commands, scripts, executable hooks, policy overrides, or automatic action instructions.

## Pack envelope

- `schema_version`: integer; v1 is currently supported.
- `pack_id` and `pack_version`: stable identity and version.
- `source`: source ID, type, trust label, validation status, version and optional update metadata.
- `profiles`: exact device/ROM profile match data.
- `packages`: package-name keyed intelligence with classification, rationale, confidence (0–100), risk, compatibility, evidence references, and separate reviewed dependency- and service-coverage flags.
- Validation requires a bounded, safe pack ID/version, non-empty bounded metadata, valid evidence source/record/version identifiers, unique profile IDs and package names within one pack, and no duplicate/self-referential package dependencies or duplicate compatibility/service values.
- Imported pack parsing rewrites nested profile/package evidence provenance to the declared pack source and version, and downgrades trust/signature claims to `unverified` / `schema_valid`. Separate packs may still contribute competing profile matches, which the resolver reports as ambiguity rather than silently choosing.

## Dependency and service coverage

`dependency_analysis_complete` and `service_analysis_complete` are independent, opt-in assertions. Missing fields deserialize to `false`. A package cannot become a cleanup candidate unless every package in the inspected inventory has resolved knowledge and both coverage flags are true. A known provider with a known consumer is protected by the consumer relationship. Missing or unreviewed service topology is unknown, not evidence that no consumer exists. These flags must be supported by reviewed, device/ROM-scoped evidence; they must never be set merely to make a plan eligible.

## Trust and validation

Trust labels are descriptive metadata, not a cryptographic trust root. Schema-valid does not mean source-authentic. Signature validation, revocation, repository policy and update activation remain future source-management responsibilities. For device identity coverage, the bundled Pixel model/codename pairs in this baseline are transcribed from the AOSP device-codename reference (last updated 2026-09-10); the source URL is recorded in `docs/KNOWLEDGE_SOURCES.md`, and each profile carries a source-attribution note. This is a reviewed static snapshot, not a live feed. Unverified/community data must not be promoted to official trust by importing it. The parser normalizes provenance for imported evidence, but the future source registry must independently authenticate a source before assigning reviewed trust; manually constructing Rust structs is not a trust boundary.

## Source selection and ingestion policy

- AOSP device/build documentation is the primary source for Android API levels, build identifiers and Google device codenames: https://source.android.com/docs/setup/reference/build-numbers
- F-Droid metadata may enrich third-party application records, but its display-only package API is not an authenticity mechanism. Security-sensitive ingestion must verify the signed repository index against a separately pinned signer; do not trust a downloaded JSON file, HTTPS alone, a self-declared trust label, or an unverified Git mirror. Reference: https://f-droid.org/docs/All_our_APIs/
- Do not infer that a third-party app is removable from its presence in an app catalog. App-catalog metadata does not establish system-package dependencies, OEM service relationships, or device-specific impact.
- Every imported record must retain source identity, source version, retrieval/observation time, exact record identifier, compatibility scope, and review status. Unavailable evidence remains unknown.

## Compatibility and matching

Compatibility ranges are inclusive. When a required compatibility fact is unknown, a constrained record does not match. Device profile matching requires an exact manufacturer plus at least one device-specific identifier (model alias, product, codename, or literal fingerprint prefix). If a supplied identifier conflicts with a constrained profile field, that profile is rejected even when another identifier matches. No fuzzy matching or inferred device identity is used.

## Conservative semantics

- Unknown or unmatched packages remain non-actionable.
- A cleanup proposal is withheld unless dependency metadata is marked complete for every package in the selected inventory; unknown/conflicting inventory entries therefore prevent proposals.
- Classification is evidence, not an authorization.
- A package's risk is separate from its classification.
- Conflicting records must be preserved as conflicts; a resolver must not silently choose the more permissive record.
- Community data cannot change core safety policy.
