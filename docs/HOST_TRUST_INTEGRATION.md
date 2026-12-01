# Host Trust Integration Specification

**Status:** PR #76 is merged and adds a GPUI desktop shell plus a read-only exact-plan review component. PRs #77–#78 are workspace formatting, lockfile, and build/Clippy maintenance; no production authenticator or trusted confirmation provider is implemented.
**Baseline:** `main` after merged PR #75.
**Scope:** Define the native host integrations and desktop prerequisites required to complete Gate B without weakening the fail-closed boundary.

## 1. Security model

Gate B contains two distinct controls:

1. **Host authentication:** the operating system verifies the currently present local user. CleanYourPhone receives only a success/failure outcome and a host-scoped identity assertion; it never receives an OS password, PIN, biometric template, or recovery secret.
2. **Exact-plan confirmation:** a CleanYourPhone-owned interactive surface presents the immutable `TrustedConfirmationView` for the exact plan digest, device, and operations. The user explicitly confirms or cancels.

A native authentication prompt is not a substitute for the app-owned plan review. A successful authentication does not imply approval. A normal CLI prompt, MCP argument, browser page, agent-controlled window, or mock provider is never an acceptable fallback.

The existing `FailClosedHostTrustProvider` remains the only default until a reviewed platform adapter is installed. A platform being recognized by `HostTrustCapabilities` does not mean Gate B is ready.

## 2. Platform integration matrix

| Host | Native verification direction | Desktop prerequisite | Fail-closed conditions |
|---|---|---|---|
| Windows 10/11 x64 | Windows Hello / `UserConsentVerifierInterop.RequestVerificationForWindowAsync` for desktop apps | A real desktop window and valid owner HWND; package/runtime/API availability must be detected | No HWND, unavailable verifier, cancellation, timeout, API failure, or identity assertion mismatch |
| macOS x64/arm64 | `LocalAuthentication.LAContext` with an explicitly selected policy | Interactive app process, localized reason, policy availability check, callback lifecycle and cancellation handling | Policy unavailable, user/system cancellation, context invalidation, timeout, or missing supported identity mapping |
| Linux x86_64 desktop | Integrate with the active desktop's native authorization facilities; evaluate Polkit only for a correctly defined system authorization action | Active graphical session and a registered desktop authentication agent; desktop/session capability detection | Headless session, missing/unregistered agent, unsupported desktop, cancellation, authorization failure, or identity mismatch |

### Windows

- Use the desktop interop API that accepts an owning `HWND`; do not call the UWP-only API as if it were a desktop implementation.
- Bind the verification request to a visible, app-owned window and a short localized reason that describes the action.
- Do not interpret API availability as successful authentication.
- The result must be tied to the currently issued authentication nonce and local operator mapping.
- Validate Windows build/API availability at runtime; compile-time `target_os` detection alone is insufficient.

Official references:
- [UserConsentVerifier desktop interop guidance](https://github.com/MicrosoftDocs/winrt-api/blob/docs/windows.security.credentials.ui/userconsentverifier.md)
- [UserConsentVerifier API](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.ui.userconsentverifier)

### macOS

- Use Apple's LocalAuthentication framework through `LAContext`; call `canEvaluatePolicy` for the chosen policy and evaluate it for each fresh sensitive approval.
- The project must explicitly choose and document the policy. `deviceOwnerAuthentication` may allow the OS-supported fallback (including the account password); biometric-only policy has different availability and recovery behavior. Do not silently change policy after a failure.
- Never collect or store the password, passcode, or biometric data in CleanYourPhone.
- Treat a successful callback as a scoped host-verification result only; bind it to the issued challenge nonce, operator mapping, and freshness window.
- Invalidate the context and reject late callbacks after cancellation or timeout.
- Provide required app metadata/usage descriptions when the chosen framework policy requires them.

Official references:
- [LocalAuthentication overview](https://developer.apple.com/documentation/localauthentication)
- [LAContext](https://developer.apple.com/documentation/localauthentication/lacontext)
- [LAContext.evaluatePolicy](https://developer.apple.com/documentation/localauthentication/lacontext/evaluatepolicy%28_%3Alocalizedreason%3Areply%3A%29)

### Linux

- Do not implement a generic password dialog, invoke `sudo`/terminal prompts, or collect PAM credentials in the application.
- Polkit authentication agents are normally supplied and registered by desktop environments. They participate in a PolicyKit authorization flow; they are not a universal stand-alone identity-verification API.
- If Polkit is selected, define a dedicated, narrowly scoped action and validate the authority result, subject/session identity, cancellation, and agent availability. Do not create a broad privileged action merely to obtain a yes/no login result.
- Detect the active desktop/session and whether a supported agent is registered. Headless or unsupported sessions remain unavailable.
- Evaluate a desktop-native alternative only when it has a documented API, a trusted UI owner, and a verifiable result that can be bound to the challenge.

Official reference:
- [Polkit authentication agents](https://freedesktop.org/software/polkit/docs/latest/polkit-agents.html)

## 3. App-owned confirmation surface requirements

The future desktop shell must own this surface and must:

- Render the complete immutable `TrustedConfirmationView`, including device identity, selected package(s), exact proposed operation(s), rationale, risk, consequences, preconditions, reversibility, and recovery limitations.
- Display the exact plan digest and confirmation challenge binding internally; the user-facing view must not rely on an agent-supplied summary.
- Provide explicit Confirm and Cancel actions. Window close, Escape, owner loss, application shutdown, timeout, and focus/session loss all mean cancellation.
- Never default-focus Confirm; require a deliberate user action after the full plan has rendered.
- Reject stale or changed plans and revalidate the digest/device immediately before accepting confirmation.
- Keep the surface local. No remote browser, MCP client, agent-controlled content, or external process can click or synthesize the confirmation.
- Support keyboard navigation, screen readers, localization, and safe handling of long package names and large plans without hiding operations.
- Avoid misleading OS branding. The app-owned plan review and OS-owned authentication prompt must be visually and semantically distinct.
- Return only a typed confirmed/cancelled result to the trusted coordinator. UI state, button labels, or caller booleans must never mint a receipt.

## 4. Adapter contract and evidence lifecycle

A production adapter must:

1. Accept only an application-created challenge and trusted localized reason.
2. Verify that the challenge is current, unexpired, and not already consumed.
3. Invoke the native OS facility through the active interactive session.
4. Bind the result to the exact challenge nonce, local operator identity, host/session context, and authentication timestamp.
5. Reject cancellation, timeout, owner-window destruction, session switch, late callback, or ambiguous identity.
6. Return opaque evidence through the existing in-crate `OperatorAuthenticator` boundary.
7. Keep the 5-minute maximum freshness policy from the approved project decisions; sensitive confirmation still has its own shorter challenge lifetime.
8. Never serialize raw native tokens or expose provider construction to CLI/MCP/agent callers.

The confirmation adapter separately receives the app-created exact-plan view, authenticated principal, and nonce-bound confirmation challenge. It can mint a receipt only after the app-owned UI returns an explicit deliberate confirmation.

## 5. Desktop UI framework decision and PR #76 boundary

The desktop presentation layer uses **GPUI Kit v0.12.0**, pinned exactly in the independent
`clean-your-phone-desktop` crate. It is the selected cross-platform Rust desktop UI framework
for Windows, macOS, and Linux. The application uses the single `gpui-kit` dependency and does
not add a direct GPUI snapshot dependency, `gpui-shell`, or a JavaScript extension runtime.

PR #76 adds the initial native window shell and a reusable `ConfirmationReview` view that
accepts the application-created immutable `TrustedConfirmationView`. It displays the selected
device, full plan digest, executable status, every proposed package operation, rationale,
risk/classification, preconditions, policy decision, and evidence references. The view has no
Confirm action, cannot mint a receipt, and is not connected to `TrustedApprovalCoordinator`,
native authentication, ADB, or any mutation path. The startup window is an empty desktop shell;
trusted application wiring is deliberately deferred to PR #80.

The desktop crate depends on `clean-your-phone-app` for the immutable presentation contract.
The shared application crate remains GUI-independent. Workspace `unsafe_code = "forbid"`
remains unchanged; this PR does not access native window handles or call platform FFI.

See [GPUI Desktop](GPUI_DESKTOP.md) for pinned dependency, toolchain, platform build prerequisites,
and current UI limitations. Arabic RTL and mixed-direction rendering remain validation tasks;
GPUI Kit's localization support is not treated as proof of complete RTL behavior.

## 6. Implementation sequence

| Step | Planned PR | Deliverable | Completion evidence |
|---|---:|---|---|
| Platform integration specification | #75 | This document, platform capability requirements, UI threat boundaries, dependency decisions | Reviewed platform matrix and no unsupported fallback |
| Desktop shell and trusted review surface | #76 | GPUI Kit v0.12.0 shell and read-only exact-plan review component; no provider or execution wiring | Cross-platform build evidence, exact-view rendering, UI lifecycle, close/cancel, accessibility, and plan-drift tests |
| Workspace formatting and dependency lockfile | #77 | Apply workspace rustfmt and commit the resolved Cargo.lock after GPUI integration | Formatting check passes and the lockfile is retained |
| Build and Clippy corrections | #78 | Fix the compile and strict-lint diagnostics reported by the first local Windows validation run | Desktop/workspace checks, tests, and Clippy rerun successfully |
| Native host authentication adapters | #79 | Windows, macOS, and supported Linux desktop implementations behind per-host feature gates | Host-specific integration tests and capability detection; unsupported hosts reject |
| Native confirmation integration and Gate B wiring | #80 | Connect app-owned surface, native auth evidence, coordinator, and one-time challenge handling | End-to-end host tests prove nonce/plan/device binding and cancellation |

After these steps, durable approvals/sessions move to PR #81; OS key store, database integrity and backup to #82; live package identity to #83; bounded mutation to #84; journal/recovery to #85; knowledge authoring to #86; remaining GUI workflows to #87; release readiness to #88. These are planning labels and may shift as PRs are reviewed.

## 7. Explicit non-goals

- No password/PIN/biometric collection or storage.
- No terminal, `sudo`, `osascript`, PowerShell credential prompt, shell helper, or arbitrary subprocess as an authentication substitute.
- No CLI-only or MCP-only approval.
- No remote confirmation UI.
- No mutation executor, Android device interaction, or ADB write command.
- No claim that Gate B is complete until all supported-host acceptance evidence passes.

## 8. Review checklist

- [ ] Windows desktop interop is invoked with a verified owning HWND.
- [ ] macOS policy and fallback behavior are explicit and user-approved.
- [ ] Linux desktop/session and authentication-agent support are detected.
- [ ] Headless and unsupported environments fail closed.
- [ ] Native results are bound to nonce, operator, host session, and freshness.
- [ ] App-owned UI presents the complete exact plan and treats every close/cancel path as rejection.
- [ ] Agent/MCP/CLI callers cannot construct providers, principals, receipts, or confirmation decisions.
- [ ] Cross-platform tests cover cancellation, timeout, stale callbacks, session switching, and plan drift.
- [ ] Gate B remains marked incomplete until evidence above is reviewed.
