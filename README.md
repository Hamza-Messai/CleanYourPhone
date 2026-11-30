# CleanYourPhone

**An open-source, agent-first Android debloating and privacy-audit toolkit.**

CleanYourPhone helps users inspect Android devices, understand installed packages and privacy exposure, prepare explainable cleanup plans, approve changes, execute them safely through ADB, and verify the results.

> **Project status:** specification and architecture planning. Implementation has not started. This repository does not currently modify Android devices.

## Principles

- Agent-first, not agent-only: CLI and MCP are first-class interfaces; CLI remains useful without an AI agent.
- Desktop-first: Windows, Linux, and macOS hosts manage Android phones and tablets through official Android Platform Tools.
- Rust-first: a reusable core owns discovery, policy enforcement, planning, execution, recovery, and audit records.
- Plan → Approval → Execute: the engine, not the agent prompt, enforces approvals and safety policy.
- Local-first privacy: no telemetry, accounts, automatic uploads, or mandatory cloud services.
- Community-extensible knowledge: device profiles and package intelligence evolve independently from core code.

## Initial support

- Android 11 / API 30 and later.
- Android phones and tablets.
- USB ADB, Android Wireless Debugging pairing, and optional legacy TCP/IP ADB with explicit warnings.
- Debloating and privacy auditing. Storage cleanup and performance tools are out of scope initially.
- No Root requirement, system-partition changes, automatic app-data deletion, or required Android companion app.

## Safety

Reversible package disabling is preferred where supported. Uninstall-for-user and sensitive permission changes require separate explicit approval. Unknown packages are not presumed safe. Every plan explains evidence, confidence, compatibility, risk, expected effect, and available rollback.

The project does not promise that app data or every system setting can be backed up or restored. Recovery is limited to state that can actually be observed and restored on the target device.

## Documentation

- [Product and architecture specification](docs/PROJECT_SPECIFICATION.md)
- [Accepted product decisions](docs/DECISIONS.md)
- [Safety model](docs/SAFETY_MODEL.md)
- [Roadmap](docs/ROADMAP.md)
- [Agent instructions](AGENTS.md)
- [Agent task entry point](PROMPT.md)
- [Security policy](SECURITY.md)
- [العربية](README.ar.md)

## License and community

Apache License 2.0. Community data-only device profiles and package knowledge packs are the first extension mechanism. Future executable plugins require a reviewed SDK and cannot override core safety policy.
