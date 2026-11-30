# Accepted Product Decisions

Approved discovery baseline as of 2026-11-30. Revisions should be proposed explicitly and recorded with rationale.

| # | Area | Decision |
|---|---|---|
| 1 | Device manufacturers | Broad Android manufacturer support through device/ROM profiles. |
| 2 | Agent integration | Agent-First, MCP server, persistent agent instructions, task prompt, and standalone CLI. |
| 3 | Execution host | Desktop-first; no required Android companion app initially. |
| 4 | Host OS | Windows, Linux, and macOS from first release. |
| 5 | Initial scope | Debloating and Privacy; storage/performance tools are future modules. |
| 6 | Safety default | Reversible disabling preferred; separate approval for uninstall and sensitive changes; no app-data deletion or root. |
| 7 | Form factors | Phones and tablets initially. |
| 8 | Architecture | Independent core, device profiles, knowledge data, and feature modules. |
| 9 | Community model | Data-only community packs first; reviewed SDK/plugins later. |
| 10 | UI sequence | CLI + MCP first; GUI later using the same engine. |
| 11 | Technology | Rust-first; ADB behind replaceable adapter; official Platform Tools initially. |
| 12 | Agent autonomy | Plan → Approval → Execute, small batches, post-action verification. |
| 13 | Connections | USB ADB, Android Wireless Debugging, optional warned legacy TCP/IP. |
| 14 | Knowledge | Offline baseline, official repo, community repos, validated imports. |
| 15 | Android floor | Android 11 / API 30 and later. |
| 16 | Backup | Snapshot observable/restorable state; JSON/ZIP export; honest recovery boundaries. |
| 17 | Package scope | Scan all visible installed apps including system/OEM/carrier/user apps; deepen analysis gradually. |
| 18 | APK sources | Extract from device where accessible and import user-selected local APK/split APK files. |
| 19 | Privacy actions | Restricted changes with explicit approvals and verification. |
| 20 | Reports | CLI, JSON, Markdown, and HTML. |
| 21 | Data privacy | Local-only; no telemetry, account, or automatic upload. |
| 22 | Knowledge updates | Check/download on request; show changes and ask approval before activation. |
| 23 | Source trust | Trust tiers, signatures, review, source disabling/revocation; no safety override. |
| 24 | Languages | English, Arabic, and French; extensible localization. |
| 25 | Distribution | Standalone executables and portable bundles initially. |
| 26 | Testing | Community compatibility lab as goal; emulator and real-device testing from the start. |
| 27 | License | Apache License 2.0. |
| 28 | Development | Core → Device Intelligence → Privacy/APK → Safe Execution/Recovery → Community → GUI. |

## Additional constraints

- The initial reference device is a Redmi Note 9S running MIUI 14 / Android 12, but it does not define the entire supported matrix.
- No AI model may independently authorize a destructive operation.
- Community data may inform recommendations but cannot execute commands or supersede core policy.
- Every package recommendation must be compatibility-scoped and source-attributed.
