# Security Policy

## Scope

CleanYourPhone handles Android device inventories, package state, permissions, APK metadata, local reports, and ADB sessions. Reports and APKs may contain sensitive information.

## Reporting a vulnerability

Do not publish exploitable vulnerabilities, pairing credentials, private keys, or personal device reports in public issues. Use GitHub private vulnerability reporting when available, or contact maintainers through a private channel listed in the repository profile.

Include affected version/commit, host OS, Android version/device profile, reproduction steps, impact, and safe proof-of-concept details. Remove serial numbers, account identifiers, tokens, and unrelated personal data.

## Security commitments

- No telemetry or automatic upload by default.
- No arbitrary shell execution from knowledge packs.
- Core-enforced approval for device mutations.
- Unknown package state is conservative.
- No root or system-partition modification in the initial scope.
- No automatic app-data deletion.
- Dependency and release integrity checks are planned quality gates.

## Supported versions

Security fixes will target the latest maintained release. The disclosure and support policy will be refined before the first stable release.
