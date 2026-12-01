# Trusted authentication and human confirmation boundary

This document defines future integration contracts. It does not claim that CleanYourPhone currently authenticates users or captures human approval.

## Separate concepts

- **Local operator/session context:** process-local attribution. It is caller-created context and is not an identity credential.
- **Authenticated principal:** opaque evidence minted only by an authentication adapter after independently verifying a credential.
- **Human confirmation receipt:** separate, opaque evidence minted only by a trusted confirmation adapter after a human sees and confirms the exact challenge.
- **Plan approval record:** existing process-local record. It is not yet bound to either of the two future opaque evidence types.

## Contract properties

The application trust module introduces provider ports for authentication and human confirmation. Authentication challenges are bounded by an identifier and time window. A human-confirmation challenge binds the authenticated principal, SHA-256 digest of the complete plan, explicitly selected device, and a bounded validity window. Its receipt is bound to that exact challenge and cannot be publicly constructed or deserialized.

The receipt must be revalidated against the same principal, plan digest, device, and current time at the point of use. A confirmation for one plan or device cannot be reused for another. Authentication expiry also invalidates subsequent receipt validation.

## What is deliberately absent

- No password, passkey, OS-account, or external identity provider implementation.
- No default/mock provider that could be mistaken for real authentication.
- No CLI/MCP method that accepts an agent-supplied boolean or string as proof of human confirmation.
- No persistent storage, signing keys, token issuance, or device executor.
- The public approval service now requires the opaque principal and confirmation receipt; the legacy local-context-only approve/validate methods are crate-private.

Provider adapters that mint opaque evidence must live inside the trusted application crate and independently verify their evidence source. A future UI/OS confirmation surface must be outside agent-controlled input. Merely implementing a provider trait in an untrusted client does not establish trust.

## Next integration requirements

1. Select and threat-model the supported local authentication mechanism(s).
2. Implement a trusted provider inside the application boundary.
3. Route approval creation through that provider and bind approvals to principal and receipt.
4. Ensure CLI/MCP agents can request a challenge but cannot forge or bypass its completion.
5. Define durable storage, crash consistency, key protection, retention, and recovery before persistence is introduced.


## Approval-service integration foundation

The public approval-recording API now requires an opaque authenticated principal, a challenge bound to the exact serialized plan digest and device, and the corresponding opaque confirmation receipt. It also checks that the principal maps to the active local operator session. Approval records capture the principal ID, challenge ID, and confirmation timestamp.

The corresponding public validation path rechecks the principal, challenge, receipt, plan digest, device, local session, and current validity window. Confirmation challenge IDs are single-use within the process-local approval service and shared by cloned service handles. The consumed-challenge registry is bounded by the same configured capacity as approval records and does not silently evict entries.

The older approval methods that accept only local operator/session context are crate-private, so CLI/MCP callers cannot use them as a substitute for trusted confirmation. No real provider currently mints the opaque evidence; therefore this does not yet enable an end-user approval workflow. Persistent storage and execution remain out of scope.
