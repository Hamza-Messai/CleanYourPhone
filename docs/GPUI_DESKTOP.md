# GPUI Desktop Application

**Status:** PR #76 is merged. PR #77 adds the workspace formatting pass and committed `Cargo.lock`; PR #78 carries follow-up build and Clippy fixes identified by the first local validation run. No production approval workflow is implemented.

## Framework decision

CleanYourPhone uses [GPUI Kit](https://gpui-kit.com/) as its cross-platform Rust desktop UI framework.

- Crate: `gpui-kit = "=0.12.0"` (exact pin; upgrade deliberately after reviewing release notes).
- License: Apache-2.0.
- Targets: Windows, macOS, and Linux desktop.
- The single `gpui-kit` dependency provides GPUI, GPUI Base, styled Components, and default assets.
- Do not add a second direct GPUI snapshot dependency; keep the GPUI versions selected by GPUI Kit aligned.
- `gpui-shell` and its JavaScript extension runtime are intentionally excluded.
- GPUI Fast is not enabled until the default backend is validated and benchmarked.

The v0.12.0 release is a minor release with breaking changes from v0.11.0. The exact version pin prevents an unreviewed GPUI Kit release from changing the direct desktop API. PR #77 adds the workspace `Cargo.lock`, which pins the resolved transitive dependency graph as well. Keep the lockfile committed and update it only as part of reviewed dependency changes.

## Workspace boundaries

- `clean-your-phone-app` remains a UI-independent shared application-services crate.
- `clean-your-phone-desktop` owns the GPUI application entry point and presentation components.
- The desktop crate consumes the public immutable `TrustedConfirmationView`; it does not construct challenges, principals, receipts, approval records, or providers.
- The `DesktopShell` remains a non-connected startup shell. `DeviceDashboard` displays only caller-supplied device, package, finding, and package-identity observations; it owns no ADB service. `CleanupProposalReview` displays a non-executable proposal without confirmation controls. `ConfirmationReview` renders the exact immutable trusted view when supplied by future trusted application wiring.
- No confirmation action, provider wiring, ADB call, device mutation, credential prompt, or JavaScript extension is present. The initial DeviceDashboard and CleanupProposalReview components accept caller-supplied data only and have no interaction handlers.
- Workspace `unsafe_code = "forbid"` remains in force. Native HWND/LocalAuthentication/Polkit integration is deferred; no FFI or raw native handle is used in this PR.

## Toolchain and platform prerequisites

The desktop crate requires Rust 1.92 or newer.

### Windows

- Windows 10 or newer.
- Rust MSVC target (not GNU).
- Visual Studio 2022 Build Tools or Community with the Desktop development with C++ workload.
- MSVC linker, Windows SDK, and CMake available on PATH.

### Linux

The upstream installation guide validates Ubuntu 24.04. Install the distribution equivalents of:

```text
gcc, g++, clang, cmake, pkg-config
libfontconfig-dev
libwayland-dev
libwebkit2gtk-4.1-dev
libxkbcommon-x11-dev
libx11-xcb-dev
libssl-dev
libzstd-dev
vulkan-validationlayers
libvulkan1
```

A working graphical Wayland or X11 session and Vulkan driver are required. A headless environment or Vulkan loader without a working driver is not sufficient. `libasound2-dev` is needed only if a future build enables the speech feature.

### macOS

- macOS 15 or newer.
- Xcode Command Line Tools.

## Build and run

From the repository root:

```sh
cargo run -p clean-your-phone-desktop
```

The first build compiles the GPUI dependency graph and can take a while. The desktop app does not connect to an Android device.

## Review UI contract

The read-only workspace components render:

- `DeviceDashboard`: connection state, device/build properties, security patch level, package inventory, classifications, confidence, rationale, and any available package-identity observations.
- `CleanupProposalReview`: plan ID, selected device, creation time, proposed operation list, and the non-executable state.

The `ConfirmationReview` component renders:

- Selected device identifier.
- Full SHA-256 plan digest.
- Plan executable flag.
- Every proposed package operation, including action, classification, risk, confidence, rationale, preconditions, policy decision, and evidence references.

All three presentation components have no Confirm/Execute button, no event handlers, and cannot mint a receipt. Data must be produced by the shared application layer and passed in by a future owner-reviewed workflow. The components do not open ADB sessions or refresh data themselves. Closing the shell simply exits this prototype; it is not yet routed into a pending confirmation challenge. Roadmap Batch #83 must add the trusted provider/coordinator integration and prove that close, Escape, shutdown, timeout, focus/session loss, and plan drift cancel rather than approve. Actual GitHub PR #80 is the Windows validation workflow; it does not implement Gate B.

## Localization and accessibility validation

GPUI Kit exposes accessibility primitives and localization support, but this does not establish complete Arabic RTL behavior for this application. Before treating the review surface as production-ready, validate:

- Arabic RTL paragraph and layout direction.
- Mixed Arabic/Latin package names, serials, digests, and punctuation.
- Long package names and large plan lists without hidden operations.
- Keyboard-only navigation and deliberate focus behavior.
- Screen-reader names, roles, state, and announcements.
- English, Arabic, and French content on Windows, Linux, and macOS.

These checks have not been run in PR #76.

## References

- [GPUI Kit Getting Started](https://gpui-kit.com/docs/getting-started/)
- [GPUI Kit Installation](https://gpui-kit.com/docs/installation/)
- [GPUI Kit Accessibility](https://gpui-kit.com/docs/accessibility/)
- [GPUI Kit release notes](https://gpui-kit.com/releases/)
