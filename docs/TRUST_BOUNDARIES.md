# Trusted authentication and human confirmation boundary

This document defines trusted integration contracts. CleanYourPhone does not yet authenticate users or capture human approval. PR #76 adds a GPUI desktop shell and read-only renderer for the immutable confirmation view, but does not connect a trusted confirmation provider.

## Separate concepts

- **Local operator/session context:** process-local attribution. It is caller-created context and is not an identity credential.
- **Authenticated principal:** opaque evidence minted only by an authentication adapter after independently verifying a credential.
- **Human confirmation receipt:** separate, opaque evidence minted only by a trusted confirmation adapter after a human sees and confirms the exact challenge.
- **Plan approval record:** existing process-local record bound to the opaque authenticated principal, exact-plan/device confirmation challenge, confirmation receipt, and active local session. It is still volatile and non-executable.

## Contract properties

The application trust module introduces provider ports for authentication and human confirmation. Authentication challenges are bounded by an identifier and time window and carry a fresh 256-bit nonce from the operating-system random source. The opaque principal stores a SHA-256 binding to that exact authentication nonce; the coordinator rejects evidence for another challenge even if visible identifiers and timestamps match. A human-confirmation challenge binds the authenticated principal, SHA-256 digest of the complete plan (therefore its operation list), explicitly selected device, bounded validity window, and its own fresh 256-bit nonce. The receipt copies and validates that nonce so it cannot be replayed against a newly issued challenge with the same visible fields. Randomness failure rejects challenge creation. Its receipt is bound to that exact challenge and cannot be publicly constructed or deserialized.

The receipt must be revalidated against the same principal, plan digest, device, and current time at the point of use. A confirmation for one plan or device cannot be reused for another. Authentication expiry also invalidates subsequent receipt validation.

## What is deliberately absent

- No password, passkey, OS-account, or external identity provider implementation; no native host authenticator or integrated trusted confirmation workflow yet. The GPUI review component is presentation-only and cannot issue a receipt.
- No default/mock provider that could be mistaken for real authentication.
- No CLI/MCP method that accepts an agent-supplied boolean or string as proof of human confirmation.
- No persistent approval/session storage, production credential store, key-management service, or device executor.
- The public approval service now requires the opaque principal and confirmation receipt; the legacy local-context-only approve/validate methods are crate-private.

Provider adapters that mint opaque evidence must live inside the trusted application crate and independently verify their evidence source. A future UI/OS confirmation surface must be outside agent-controlled input. Merely implementing a provider trait in an untrusted client does not establish trust.

## Next integration requirements

PR #71 (merged) hardens evidence with cryptographically random nonce binding. PR #73 (merged) adds an immutable exact-plan presentation contract and explicit cancellation; it does not implement a trusted UI. PR #74 adds host-platform reporting and default providers that reject both trust steps. PR #75 documents platform requirements and splits implementation into a desktop shell/exact-plan UI (#76), native authentication (#77), and trusted confirmation wiring (#78). PR #76 adds an independently packaged GPUI Kit v0.12.0 desktop shell and a read-only renderer consuming `TrustedConfirmationView`; it does not provide Confirm/Cancel decisions, instantiate `HumanConfirmationProvider`, authenticate the operator, or execute any operation. Windows desktop verification requires a real owning HWND; macOS uses LocalAuthentication; Linux support depends on a registered supported desktop authentication agent. The remaining Gate B work is actual tested platform-native verification and a real app-owned confirmation surface, with close/cancel handling and fail-closed unsupported-host behavior.

1. Build the confirmation presentation from the exact approved plan, including selected device, every proposed package operation, rationale, and preconditions; show that approval alone does not execute it.
2. Select and threat-model the supported local authentication mechanism(s).
3. Implement actual OS authentication and trusted-window adapters inside the application boundary; the current default provider must remain fail-closed.
4. Route approval creation through those providers and bind approvals to principal and receipt.
5. Ensure CLI/MCP agents can request a challenge but cannot forge or bypass its completion.
6. Define durable storage, crash consistency, key protection, retention, and recovery before persistence is introduced.


## Approval-service integration foundation

The public approval-recording API now requires an opaque authenticated principal, a challenge bound to the exact serialized plan digest and device, and the corresponding opaque confirmation receipt. It also checks that the principal maps to the active local operator session. Approval records capture the principal ID, challenge ID, and confirmation timestamp.

The corresponding public validation path rechecks the principal, challenge, receipt, plan digest, device, local session, and current validity window. Confirmation challenge IDs are single-use within the process-local approval service and shared by cloned service handles. The consumed-challenge registry is bounded by the same configured capacity as approval records and does not silently evict entries.

The older approval methods that accept only local operator/session context are crate-private, so CLI/MCP callers cannot use them as a substitute for trusted confirmation. No real provider currently mints the opaque evidence; therefore this does not yet enable an end-user approval workflow. Persistent storage and execution remain out of scope.


## Orchestration boundary

The application crate now contains a coordinator for the ordered authentication, confirmation, and approval sequence. It creates bounded challenges internally, validates that authentication evidence belongs to the requested local operator and does not outlive its authentication challenge, binds human confirmation to the exact serialized plan digest and selected device, and records approval only after the receipt has been validated. Its grant retains opaque evidence in memory and intentionally has no Serde representation. The coordinator has no default providers; production provider adapters must be implemented inside the trusted application boundary. The test-only providers are not shipped as production implementations.

Challenge identifiers are correlation identifiers, not credentials. They must be generated by trusted application wiring, not supplied by an agent. Nonces are generated inside the trust boundary and are the cryptographic challenge binding; IDs alone are never accepted as evidence. This coordinator remains process-local and does not revalidate live device state or execute operations.


## Pre-execution gate boundary

The application now offers a pre-execution guard that composes the trusted approval coordinator with the read-only device preflight service. Initial capture validates the grant before observing the selected device and exact plan targets. Every subsequent batch check validates the same grant again (including the authenticated principal, human-confirmation receipt, plan/device binding, and active local session), enforces a maximum age for the original evidence, then re-reads device/build identity and target package observations. The default evidence lifetime is 30 seconds and can be reduced by trusted application wiring.

The result is a timestamped observation only, not a bearer capability or authorization token. The check must be repeated immediately before each small batch. It does not eliminate the time-of-check/time-of-use race, does not inspect package version or signing-certificate state, and is not connected to any executor. No production authentication or confirmation provider, persistence, or device mutation is introduced.
