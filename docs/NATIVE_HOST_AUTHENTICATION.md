# Native Host Authentication and Trusted Confirmation

**Status:** architecture decision and implementation boundary for roadmap Gate B / Batches #82–#83. No production host authenticator or confirmation adapter is implemented by this document. The application remains fail-closed on every host.

## 1. Two independent security decisions

Authentication answers: **which local OS account is present, and did the OS verify that account holder recently?**

Human confirmation answers: **did that authenticated person deliberately approve this exact cleanup plan for this exact device?**

Neither result can substitute for the other. A biometric/user-presence prompt is not consent to an operation. A Confirm button is not proof of the authenticated OS account.

The existing contracts already bind cryptographic challenge nonces, authenticated-principal evidence, confirmation receipts, plan digest, device selection and operation list. The missing production work is the trusted host adapter, OS-account-to-operator binding, and an app-owned interactive confirmation decision that cannot be completed by CLI, MCP, imported knowledge, or an agent.

## 2. Workspace safety constraint

The workspace sets Rust `unsafe_code = "forbid"`. This is an intentional security boundary, not a formatting preference.

Do not:
- weaken the workspace lint to `deny`, `warn`, or `allow`;
- add crate-level allowances or hide unsafe FFI in a new workspace crate;
- treat process name, `whoami`, environment variables, keyring unlock, or a successful command exit as native user authentication;
- use a CLI password prompt, `sudo`, `pkexec` shell wrapper, or agent-provided boolean as proof of identity or consent.

If a platform API requires unsafe FFI, the implementation must first select and review a maintained safe wrapper that exposes the required operation without introducing unsafe code into this workspace. Review its source, ownership/lifetime rules, supported OS versions, cancellation semantics, identity binding, and license before adding it. If no acceptable safe wrapper exists, keep that platform unavailable and fail closed. A separately audited native helper outside this Rust workspace would require a separate threat model and owner review; it must not become an unreviewed bypass.

## 3. Platform integration requirements

### Windows desktop

The supported desktop path is the desktop interop API `IUserConsentVerifierInterop::RequestVerificationForWindowAsync`, with the actual app-owned `HWND` and a short, non-sensitive prompt. The UWP-only `UserConsentVerifier.RequestVerificationAsync` overload is not the desktop integration path.

- The documented desktop interop path requires an owning window handle; the API is available beginning with Windows build 22000.
- The current Rust `windows` crate binding marks the desktop interop method `unsafe`. The workspace forbids unsafe code, and the current GPUI shell has not established a reviewed safe HWND/interop adapter. Therefore Windows native authentication remains **NotImplemented** until an audited safe wrapper and HWND ownership contract are accepted.
- Only the explicit OS result equivalent to `Verified` may produce a successful authentication result. Canceled, device-not-present, disabled, busy, unavailable, unknown, or error results fail closed.
- Bind the successful result to the current Windows account's stable SID and the application's local operator mapping. The user-presence result alone does not supply that mapping and must not be replayed as a reusable login.
- Do not claim support on Windows versions below the documented API minimum for this desktop flow.

### macOS

Use Apple's `LocalAuthentication` policy evaluation through a reviewed, maintained safe Rust binding.

- Evaluate a fresh policy for every sensitive approval; do not cache a previous success as permanent authentication.
- Bind the result to the current local account identity and a registered CleanYourPhone operator.
- Return only the policy result, method/policy metadata, and bounded verification time. Never collect or persist biometric material, passcodes, or reusable secrets.
- Cancellation, lockout, unavailable policy, invalid context, timeout, or any unexpected result fails closed.
- A successful `LAContext` policy evaluation is authentication only. The separate exact-plan confirmation remains mandatory.

### Linux desktop

Support only explicitly tested interactive desktop sessions with a supported authentication agent and a reviewed D-Bus/Polkit or equivalent safe binding.

- Bind the request to the current local desktop-session subject and stable UID; do not trust a caller-supplied PID, UID, session name, or D-Bus string.
- Require interactive user presence through the active desktop authentication agent.
- Secret Service unlock is key-store availability, not proof that the current person approved a cleanup plan.
- Headless/server sessions, missing agents, non-interactive sessions, unsupported desktop environments, authorization denials, and service errors remain unavailable for approval.
- Do not fall back to shelling out to `sudo`, `pkexec`, PAM command-line prompts, or arbitrary helper commands.

## 4. Authenticated principal construction

Only the trusted application adapter may call the internal principal-construction path. The adapter must:

1. Receive a challenge created by the application; it must not accept challenge IDs, nonces, or desired operator IDs from MCP/CLI arguments as evidence.
2. Check challenge issuance and expiry using the application clock and reject expired or malformed challenges.
3. Invoke the selected OS authentication API in the foreground application window/session.
4. Resolve the OS account identifier (Windows SID, macOS local account identity, or Linux UID/session subject) to an explicitly registered `LocalOperatorId`. Unknown or ambiguous account mappings fail closed.
5. Bind the result to the exact authentication challenge nonce digest, issuer, method/policy, OS account identifier, verification time, operator, and bounded principal expiry.
6. Return no reusable password, PIN, biometric sample, keychain secret, or authentication token to the caller.
7. Reject challenge replay, duplicate completion, provider errors, cancellation, account/session switching, and clock rollback.

The application must not infer identity from the current process account alone. Process-account identity is attribution context; it is not proof that the human operator is present.

## 5. Trusted human-confirmation surface

The future confirmation surface must be owned by the CleanYourPhone desktop application and connected directly to `TrustedApprovalCoordinator` through `HumanConfirmationProvider`.

It must display the immutable `TrustedConfirmationView` and exact challenge binding:
- selected device identity and build;
- canonical plan digest;
- each package and exact operation;
- classification, risk, confidence, rationale, and evidence;
- preconditions, consequences, reversibility, and recovery limitations;
- a short challenge code/phrase and expiry.

It must require a deliberate, explicit confirmation gesture. There is no default-yes, preselected consent, timeout acceptance, or approval based on closing the window.

The following outcomes must all cancel/reject and must not create an approval:
- Cancel button, window close, Escape, application shutdown, provider error, authentication/session loss, challenge expiry, or plan/device/operation drift.
- A changed plan requires a new authentication and confirmation flow.
- A confirmed receipt is constructed inside the trusted application boundary and is bound to the confirmation nonce, authenticated principal, device, exact plan digest, operation list, and expiry. CLI/MCP/agent clients may observe status but cannot submit or mint the receipt.

The GPUI review components currently accept supplied data and render read-only content. They do not yet own confirmation event handling, cancellation delivery, authentication prompts, or coordinator wiring.

## 6. Gate B acceptance checklist

Gate B remains incomplete until all applicable host checks pass:

- [ ] A reviewed safe native adapter is available on each supported host; unsupported hosts remain fail-closed.
- [ ] OS account identity maps unambiguously to a registered local operator.
- [ ] Authentication is fresh, nonce-bound, expiring, replay-resistant, and invalidated on account/session change.
- [ ] Exact-plan confirmation is displayed in an app-owned surface with deliberate Confirm and Cancel decisions.
- [ ] Cancel, close, Escape, timeout, shutdown, focus/session loss, provider error, and plan drift all reject approval.
- [ ] The coordinator alone validates and consumes both decisions; CLI, MCP and agent input cannot mint identity or consent.
- [ ] Integration tests cover success, cancellation, replay, expired challenge, wrong operator, wrong device, wrong plan, duplicate completion, provider failure, and restart.
- [ ] Windows HWND ownership and minimum OS version, macOS policy availability, and Linux desktop-agent availability are validated on supported targets.
- [ ] No workspace unsafe-code exception was added to implement a platform call.
- [ ] Independent security review accepts the provider and exact-plan confirmation boundary.

Until these criteria are met, `HostTrustCapabilities::is_gate_b_ready()` must remain false and `FailClosedHostTrustProvider` must remain the default.

## 7. Upstream API references

- [Microsoft: UserConsentVerifier desktop interop](https://learn.microsoft.com/en-us/windows/win32/api/userconsentverifierinterop/nn-userconsentverifierinterop-iuserconsentverifierinterop)
- [Microsoft: RequestVerificationForWindowAsync](https://learn.microsoft.com/en-us/windows/win32/api/userconsentverifierinterop/nf-userconsentverifierinterop-iuserconsentverifierinterop-requestverificationforwindowasync)
- [Microsoft: UserConsentVerifier API](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.ui.userconsentverifier)
- [Apple: LocalAuthentication](https://developer.apple.com/documentation/localauthentication)
- [Polkit: Authentication Agent API](https://www.freedesktop.org/software/polkit/docs/latest/)

This document defines the conservative implementation contract. It does not itself implement authentication, confirmation, or device authorization.
