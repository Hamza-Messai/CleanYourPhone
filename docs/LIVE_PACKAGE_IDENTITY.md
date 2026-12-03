# Live Android package identity and pre-execution revalidation

Status: initial read-only Gate D implementation on review branch `feat/86-live-package-identity-revalidation`. This is not Gate D acceptance and does not enable device mutation.

## Observation contents

For each target package, the ADB backend attempts to collect:

- Exact package identifier and current PackageManager version code / optional version name.
- Package-manager app ID (with the older `userId` field accepted as an alias).
- Foreground Android user ID from `am get-current-user`.
- The selected user's installed, enabled, hidden, and suspended state.
- Package code path and every base/split APK path reported by `pm path`.
- SHA-256 certificate digest set obtained from local signature verification of every installed APK split.

The model keeps the PackageManager app ID separate from Android's active user/profile ID. A certificate digest identifies signer material; it is not proof that the publisher is trusted or that the application is safe.

## Read-only collection flow

1. Read the foreground user with `adb shell am get-current-user`.
2. Read the exact package block with `adb shell dumpsys package <package>`.
3. Read APK paths with `adb shell pm path <package>`; paths are restricted to known absolute Android package roots and safe path components, including Android's randomized `==` install-directory suffixes.
4. Stream the base APK and every split APK to a newly created host temporary directory. The directory is created with mode 0700 on Unix; the existing extraction limits still apply (256 APKs, 1 GiB per APK, 4 GiB total).
5. Inspect every extracted split with local `aapt` and require its package name and version code to match the PackageManager observation.
6. Verify every split with local `apksigner`, require a SHA-256 digest for each signer, normalize and sort the digest set, and require all splits to have the same signer set.
7. Re-read the foreground user, package metadata, and APK paths. Reject the observation if any changed during extraction or signature verification.
8. Remove the temporary directory before returning. An extraction or verification error never returns a partial identity.

The ADB operations above are read-only. No install, uninstall, disable, enable, permission, AppOps, shell-write, root, or data-clear command is introduced. Local `aapt` / `apksigner` run only against the temporary host copies.

## Preflight behavior

The application preflight evidence now includes the complete package identity for each plan target. Revalidation re-collects each identity and rejects any difference in version, signer digest, active user, installation/enabled/hidden/suspended state, code path, or split APK path.

A backend that cannot provide a complete identity returns `None`; preflight rejects that target. Missing version, missing user state, empty APK path set, missing/invalid signer digest, conflicting split signers, or package identity changing during collection also fails closed. No partial identity is treated as sufficient evidence.

This remains an observation, not a bearer token. Any future executor must invoke the trusted approval/pre-execution guard and repeat Gate D inspection immediately before every bounded batch.

## Parser and platform limits

- The parser requires exactly one matching `Package [name]` block. An updated system package can appear in both live and hidden-system package blocks; this initial implementation rejects ambiguous duplicate blocks rather than guessing which block is authoritative.
- Unknown or changed OEM/ROM `dumpsys` formats are rejected. The parser supports the observed `appId` field and older `userId` alias.
- `am get-current-user` requires a supported Android version; the project's current Android API floor is 30.
- The observation is not atomic at the PackageManager/kernel level. Re-reading package metadata, user ID, and APK paths bounds the observation window but does not eliminate every possible race with a privileged concurrent actor.
- Package signer equality does not establish trusted publisher identity. Trust decisions remain in the signed-knowledge/review and policy layers.

## Validation state

Parser and preflight regression tests were added for current-user parsing, exact package/user selection, modern randomized APK paths, unavailable identity, and version/signer drift. They have not been run. No local Rust command, formatter, build, Clippy, emulator, real device, or CI validation was performed during this implementation pass.

The Batch #85 parent review branch also still needs its external keyring dependency graph resolved into `Cargo.lock`; this branch adds the already-existing `clean-your-phone-apk` workspace crate to the ADB package's lock entry, but cannot claim the full workspace lockfile is synchronized.
