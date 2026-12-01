# Knowledge Schema v1

CleanYourPhone knowledge is declarative data. It may describe package classifications, device profile matching, compatibility, dependency/service signals, and provenance. It must never contain shell commands, scripts, executable hooks, policy overrides, or automatic action instructions.

## Pack envelope

- `schema_version`: integer; v1 is currently supported.
- `pack_id` and `pack_version`: stable identity and version.
- `source`: source ID, type, trust label, validation status, version and optional update metadata.
- `profiles`: exact device/ROM profile match data.
- `packages`: package-name keyed intelligence with classification, rationale, confidence (0–100), risk, compatibility, evidence references, and a reviewed dependency-coverage flag.
- Validation requires a bounded, safe pack ID/version, non-empty bounded metadata, valid evidence source/record/version identifiers, unique profile IDs and package names within one pack, and no duplicate/self-referential package dependencies or duplicate compatibility/service values.
- Imported pack parsing rewrites nested profile/package evidence provenance to the declared pack source and version, and downgrades trust/signature claims to `unverified` / `schema_valid`. Separate packs may still contribute competing profile matches, which the resolver reports as ambiguity rather than silently choosing.

## Trust and validation

Trust labels are descriptive metadata, not a cryptographic trust root. Schema-valid does not mean source-authentic. Signature validation, revocation, repository policy and update activation are future source-management responsibilities. Unverified/community data must not be promoted to official trust by importing it. The parser normalizes provenance for imported evidence, but the future source registry must independently authenticate a source before assigning reviewed trust; manually constructing Rust structs is not a trust boundary.

## Compatibility and matching

Compatibility ranges are inclusive. When a required compatibility fact is unknown, a constrained record does not match. Device profile matching requires an exact manufacturer plus at least one device-specific identifier (model alias, product, codename, or literal fingerprint prefix). If a supplied identifier conflicts with a constrained profile field, that profile is rejected even when another identifier matches. No fuzzy matching or inferred device identity is used.

## Conservative semantics

- Unknown or unmatched packages remain non-actionable.
- A cleanup proposal is withheld unless dependency metadata is marked complete for every package in the selected inventory; unknown/conflicting inventory entries therefore prevent proposals.
- Classification is evidence, not an authorization.
- A package's risk is separate from its classification.
- Conflicting records must be preserved as conflicts; a resolver must not silently choose the more permissive record.
- Community data cannot change core safety policy.
