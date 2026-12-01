# Safety Model

## 1. Enforcement boundary

The Rust application core is the enforcement boundary. Prompts, AGENTS.md, MCP tool descriptions, client-side dialogs, and package knowledge data are not trusted enforcement mechanisms.

Every mutation must pass through the same policy service regardless of whether it originates from CLI, MCP, or a future GUI.

## 2. Modes

- **Inspect:** read-only discovery, inventory, permissions, and APK analysis.
- **Plan:** create a deterministic reviewable plan; no mutation.
- **Approve:** record explicit approval bound to plan, device identity, and operations.
- **Execute:** run only approved operations after precondition checks.
- **Verify:** inspect the device again and compare actual with expected state.
- **Recover:** offer only supported inverse operations whose prerequisites still hold.

Default mode is Inspect. There is no implicit auto-clean mode.

## 3. Risk tiers

| Tier | Meaning | Required treatment |
|---|---|---|
| R0 — Read-only | Observation and analysis | No mutation approval. |
| R1 — Low | Reversible, narrowly scoped change | Explicit plan approval. |
| R2 — Medium | Feature-affecting or OEM-sensitive change | Operation-level approval and compatibility evidence. |
| R3 — High | Uninstall-for-user, sensitive permission/AppOps changes, uncertain impact | Separate explicit approval immediately before execution; show consequences and recovery limits. |
| Blocked | Unsupported or prohibited | Reject in core; no override. |

Risk is contextual. A package is not globally safe to disable across all devices and OS versions.

## 4. Prohibited initial-scope operations

- Root escalation or root as a product prerequisite.
- System partition writes, firmware flashing, bootloader changes.
- Automatic deletion of app data, cache wiping, or package data reset.
- Arbitrary shell/script execution supplied by knowledge packs or AI output.
- Silent enabling of TCP/IP ADB or leaving debugging ports exposed.
- Bulk uninstall without per-operation review.
- Treating unknown packages as safe.
- Guaranteed full app-data backup or restoration claims.

## 5. Approval binding

An approval record binds to:
- unique plan ID and immutable plan digest;
- selected device identity;
- local operator ID and exact session ID, validated at approval time and revalidated on every approval validation;
- exact package/component identifiers and operation parameters;
- risk tier and displayed consequence summary;
- approving user action and timestamp;
- expiry and invalidation conditions.

Approval is invalidated if device identity, package version/state, or relevant preconditions change. The executor revalidates before each batch.

MCP elicitation may be used when supported. Clients without it must use a CLI approval fallback. Tool invocation itself is not approval.

Current implementation foundation: validated local operator/session domain types are available. A local operator label is not proof of authentication, and a session context is not a credential or user confirmation. Session contexts bind to one operator, have explicit issue/expiry times, and support revocation in the domain model; a bounded process-local lifecycle registry supports explicit registration, owner-scoped validation, and revocation. The registry is volatile, retains expired/revoked records until process exit, and is not an authentication provider. The `PlanApprovalService` owns the exact session registry used for approval recording and validation; its cloned handles share both registries. Session registration and revocation go through that service, and callers cannot substitute a different session registry on individual approval calls. Approval records capture the local operator ID and exact session ID alongside the SHA-256 digest of the complete serialized plan and selected device. Recording validates the session at approval time; every subsequent validation rechecks it against the same owned registry, so expiry or revocation blocks validation. The approval registry has a configurable non-zero capacity (default 1,024 records), shared by cloned handles; it rejects new records when full and never silently evicts expired or invalidated entries. Before recording, it validates package identifier syntax, unique package targets, bounded confidence, conservative classification/risk values, approval gates, and precondition consistency. Records support expiry, explicit invalidation, duplicate-ID rejection, and exact-plan validation. This remains contextual attribution only: local operator/session values are not authenticated identity, credentials, or proof of trusted human confirmation. Approval and session records remain process-local, and plans remain non-executable.

Execution is intentionally unavailable today. The current pre-execution guard is a read-only observation and is not an authorization token. No ADB mutation method is exposed. An executor must not be introduced until production authentication and out-of-agent human confirmation exist, approvals and revocation survive restart under a documented storage/key policy, and package version/signature state is revalidated immediately before each bounded batch.

## 6. Execution safeguards

- Construct structured arguments; never concatenate untrusted text into shell commands.
- Allowlist operations and validate every argument.
- Use bounded batches with stop-on-unexpected-state behavior.
- Apply timeouts and cancellation; record command outcome.
- Do not continue after failed preconditions or unexpected verification.
- Prevent target ambiguity when multiple devices are connected.
- Avoid retries for non-idempotent actions unless current state proves safe.
- Close sessions and never leave legacy TCP/IP debugging enabled by default.

## 7. Unknowns and false positives

Unknown package state is conservative and non-actionable by default. Heuristics, SDK signatures, and package relationships must include evidence, version, source, and confidence. A finding is not proof that an app is malicious or unnecessary.

AI-generated explanations are summaries only. Action eligibility comes from deterministic inspection and trusted policy data.

## 8. Recovery contract

Store pre-change observations and supported inverse operations. Before recovery, confirm device identity and check current state. Report partial recovery honestly.

Some permissions, AppOps, OEM settings, app data, and protected system state may not be readable or writable on every device. Label each field as observed/restorable, observed/not restorable, inferred, or inaccessible/unknown.

A backup is not a full device image and does not replace the manufacturer's backup process.

## 9. Untrusted inputs and audit

Treat ADB output, package metadata, APK contents, filenames, imported lists, and remote repositories as untrusted. Validate schemas, sizes, and paths; reject traversal; never execute data-pack contents.

Record device/session identity, scan evidence, source versions, plan digest, approval, operation start/end, outcome, verification, and recovery availability. Never log ADB pairing secrets, private keys, or unrelated personal data.


The application now defines opaque authenticated-principal and human-confirmation receipt types and binds the public approval-recording path to both. The confirmation challenge includes the exact plan digest and selected device; its receipt is checked against the same principal, plan, device, and validity window. A challenge identifier can authorize only one approval record within the bounded process-local service, including across cloned handles. Local-context-only approval methods are crate-private. These are trust-boundary contracts, not a working authentication or human-confirmation provider: no public client can mint the opaque evidence, and no execution path consumes the records yet.


The application layer now offers an orchestration seam that orders authentication, exact-plan/device human confirmation, and approval recording. The flow rejects principals for another local operator or whose lifetime exceeds the issued authentication challenge. Confirmation challenge lifetime is capped by principal expiry, and receipt validation rechecks the challenge principal, plan digest, device, confirmation timestamp, and expiry relationship. The returned grant is process-local and non-serializable. No production providers, device-state revalidation, executor, persistence, or recovery mechanism is included.


## Read-only preflight implementation boundary

The application now has an opaque, process-local preflight snapshot tied to an approved plan and device. It checks that the selected device is uniquely present and in the ready state, compares device-list identity and allow-listed build properties, and records the exact package-manager observations for every target package. A later read-only revalidation rejects changes in those observations. This snapshot is not a bearer capability or proof of authorization: callers must separately validate the trusted approval, principal, receipt, and session. Package version/signature state is not yet observed, ADB inspection is not atomic with a future operation, and no executor consumes this evidence. A future executor must revalidate immediately before each small batch.


## 10. Pre-execution audit behavior

The trusted pre-execution guard records count-only capture and revalidation outcomes. These events deliberately omit device serials, package identifiers, plan contents, challenge identifiers, and credential material. The process-local audit log is bounded (10,000 records by default, configurable to a positive capacity), clone-shared, append-only, and never silently evicts entries. When full, it rejects new events; the guard fails closed rather than returning successful evidence without recording its corresponding event. This is not durable or tamper-evident audit storage and does not survive process termination.
