use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use clean_your_phone_adb::AdbClient;
use clean_your_phone_apk::{AaptClient, AaptComponent, AaptComponentClient, ApkComponentInventory, ApkFeature, ApkMetadata, ApkSignatureReport, ApkSignerClient, ApkSdkAnalysis, TrackerAnalysis, analyze_sdk_compatibility, analyze_trackers};
use clean_your_phone_app::{InspectionService, analysis::DeviceAnalysisReport, privacy::{self, PermissionFinding}};
use clean_your_phone_core::{AndroidAppOp, AndroidDevice, AndroidDeviceInfo, AndroidPackage, AndroidPermission, DeviceId, PackageName};
use clean_your_phone_knowledge::bundled_baseline;
use serde::Serialize;

#[derive(Debug, Parser)]
#[command(
    name = "clean-your-phone",
    version,
    about = "Local-first Android debloating and privacy auditing",
    long_about = "CleanYourPhone provides read-only host diagnostics, device discovery, device-property inspection, package inventory, permission and AppOps inspection, and local package intelligence with non-executable cleanup proposals. It does not modify Android devices."
)]
struct Cli {
    /// Optional path to the official Android Debug Bridge executable.
    #[arg(long, global = true, value_name = "PATH")]
    adb_path: Option<PathBuf>,

    /// Print machine-readable JSON instead of a human-readable view.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Check the host-side ADB executable. Does not contact a device.
    Doctor,
    /// List devices known to the local ADB server.
    Devices,
    /// Read allow-listed Android build and product properties.
    DeviceInfo {
        /// Exact serial shown by the devices command.
        #[arg(long, value_name = "SERIAL")]
        serial: String,
    },
    /// List installed packages for one explicitly selected device (read-only).
    Packages {
        /// Exact serial shown by the devices command.
        #[arg(long, value_name = "SERIAL")]
        serial: String,
    },
    /// Inspect requested and reported grant state for one package (read-only).
    Permissions {
        #[arg(long, value_name = "SERIAL")]
        serial: String,
        #[arg(long, value_name = "PACKAGE")]
        package: String,
    },
    /// Inspect package-scoped AppOps modes without changing them.
    #[command(name = "appops")]
    AppOps {
        #[arg(long, value_name = "SERIAL")]
        serial: String,
        #[arg(long, value_name = "PACKAGE")]
        package: String,
    },
    /// Inspect manifest-derived metadata from a local APK using Android SDK Build Tools.
    ApkMetadata {
        /// Path to a user-selected local APK file.
        #[arg(long, value_name = "APK")]
        apk: PathBuf,
        /// Optional path to the Android SDK Build Tools aapt executable.
        #[arg(long, value_name = "PATH")]
        aapt_path: Option<PathBuf>,
    },
    /// Inventory activities, services, receivers, and providers in a local APK manifest.
    ApkComponents {
        /// Path to a user-selected local APK file.
        #[arg(long, value_name = "APK")]
        apk: PathBuf,
        /// Optional path to the Android SDK Build Tools aapt executable.
        #[arg(long, value_name = "PATH")]
        aapt_path: Option<PathBuf>,
    },
    /// Analyze min/target SDK declarations and compatibility observations for a local APK.
    ApkSdkAnalysis {
        #[arg(long, value_name = "APK")]
        apk: PathBuf,
        #[arg(long, value_name = "PATH")]
        aapt_path: Option<PathBuf>,
    },
    /// Match a local APK manifest against the bundled tracker/advertising SDK signatures.
    ApkTrackers {
        /// Path to a user-selected local APK file.
        #[arg(long, value_name = "APK")]
        apk: PathBuf,
        /// Optional path to the Android SDK Build Tools aapt executable.
        #[arg(long, value_name = "PATH")]
        aapt_path: Option<PathBuf>,
    },
    /// Export a consolidated local APK privacy and manifest audit report.
    ApkReport {
        /// Path to a user-selected local APK file.
        #[arg(long, value_name = "APK")]
        apk: PathBuf,
        /// Optional path to the Android SDK Build Tools aapt executable.
        #[arg(long, value_name = "PATH")]
        aapt_path: Option<PathBuf>,
        /// Optional path to the Android SDK Build Tools apksigner executable.
        #[arg(long, value_name = "PATH")]
        apksigner_path: Option<PathBuf>,
        /// Optional destination for the generated Markdown or JSON report.
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
    },
    /// Verify a local APK signature and inspect its signing certificate fingerprints.
    ApkSignature {
        /// Path to a user-selected local APK file.
        #[arg(long, value_name = "APK")]
        apk: PathBuf,
        /// Optional path to the Android SDK Build Tools apksigner executable.
        #[arg(long, value_name = "PATH")]
        apksigner_path: Option<PathBuf>,
    },
    /// Run local package intelligence and create a non-executable cleanup proposal.
    Analyze {
        /// Exact serial shown by the devices command.
        #[arg(long, value_name = "SERIAL")]
        serial: String,
    },
}

#[derive(Serialize)]
struct ApkAuditReport {
    schema_version: &'static str,
    metadata: ApkMetadata,
    signature: ApkSignatureReport,
    components: ApkComponentInventory,
    component_exposure_findings: Vec<ApkComponentExposureFinding>,
    sdk_compatibility: ApkSdkAnalysis,
    tracker_analysis: TrackerAnalysis,
    permission_findings: Vec<PermissionFinding>,
    scope: Vec<&'static str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ComponentExposureAssessment {
    NotExported,
    ExportedWithComponentPermission,
    ExportedPermissionInheritanceUnknown,
    ExportedStateUnknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct ApkComponentExposureFinding {
    kind: String,
    name: String,
    exported: Option<bool>,
    has_intent_filter: bool,
    component_permission: Option<String>,
    assessment: ComponentExposureAssessment,
}

#[derive(Serialize)]
struct DoctorReport {
    adb_version: String,
    device_operations_performed: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut adb = AdbClient::new();

    if let Some(path) = cli.adb_path.as_ref() {
        adb = adb.with_executable(path);
    }

    let inspection = InspectionService::new(adb.clone());

    match cli.command {
        Commands::Doctor => {
            let version = adb
                .version()
                .await
                .context("could not run ADB version check")?;
            let report = DoctorReport {
                adb_version: version.trim().to_owned(),
                device_operations_performed: false,
            };
            if cli.json {
                print_json(&report)?;
            } else {
                println!("ADB executable: available");
                println!("{}", report.adb_version);
                println!("Android device commands executed: no");
            }
        }
        Commands::Devices => {
            let devices = inspection
                .discover_devices()
                .await
                .context("could not list ADB devices")?;
            if cli.json {
                print_json(&devices)?;
            } else {
                print_devices(&devices);
            }
        }
        Commands::DeviceInfo { serial } => {
            let device_id = DeviceId::new(serial).context("invalid device serial")?;
            let info = inspection
                .inspect_device(&device_id)
                .await
                .context("could not inspect Android device properties")?;
            if cli.json {
                print_json(&info)?;
            } else {
                print_device_info(&info);
            }
        }
        Commands::Packages { serial } => {
            let device_id = DeviceId::new(serial).context("invalid device serial")?;
            let packages = inspection
                .inspect_packages(&device_id)
                .await
                .context("could not list installed packages")?;

            if cli.json {
                print_json(&packages)?;
            } else {
                print_packages(&packages);
            }
        }
        Commands::Permissions { serial, package } => {
            let device_id = DeviceId::new(serial).context("invalid device serial")?;
            let package_name = PackageName::new(package).context("invalid Android package name")?;
            let findings = inspection
                .inspect_package_permissions(&device_id, &package_name)
                .await
                .context("could not inspect package permissions")?;
            if cli.json {
                print_json(&findings)?;
            } else {
                print_permissions(&findings);
            }
        }
        Commands::AppOps { serial, package } => {
            let device_id = DeviceId::new(serial).context("invalid device serial")?;
            let package_name = PackageName::new(package).context("invalid Android package name")?;
            let operations = inspection
                .inspect_package_app_ops(&device_id, &package_name)
                .await
                .context("could not inspect package AppOps")?;
            if cli.json {
                print_json(&operations)?;
            } else {
                print_app_ops(&operations);
            }
        }
        Commands::ApkMetadata { apk, aapt_path } => {
            let mut aapt = AaptClient::new();
            if let Some(path) = aapt_path {
                aapt = aapt.with_executable(path);
            }
            let metadata = aapt
                .inspect(&apk)
                .await
                .context("could not inspect local APK metadata with aapt")?;
            if cli.json {
                print_json(&metadata)?;
            } else {
                print_apk_metadata(&metadata);
            }
        }
        Commands::ApkComponents { apk, aapt_path } => {
            let mut aapt = AaptComponentClient::new();
            if let Some(path) = aapt_path {
                aapt = aapt.with_executable(path);
            }
            let inventory = aapt.inspect(&apk).await
                .context("could not inspect local APK manifest components with aapt")?;
            if cli.json {
                print_json(&inventory)?;
            } else {
                print_apk_components(&inventory);
            }
        }
        Commands::ApkSdkAnalysis { apk, aapt_path } => {
            let mut aapt = AaptClient::new();
            if let Some(path) = aapt_path { aapt = aapt.with_executable(path); }
            let metadata = aapt.inspect(&apk).await.context("could not inspect local APK SDK metadata with aapt")?;
            let analysis = analyze_sdk_compatibility(&metadata);
            if cli.json { print_json(&analysis)?; } else { print_apk_sdk_analysis(&analysis); }
        }
        Commands::ApkTrackers { apk, aapt_path } => {
            let mut aapt = AaptClient::new();
            if let Some(path) = aapt_path.as_ref() {
                aapt = aapt.with_executable(path);
            }
            let metadata = aapt.inspect(&apk).await
                .context("could not inspect local APK metadata for tracker analysis")?;
            let mut components = AaptComponentClient::new();
            if let Some(path) = aapt_path {
                components = components.with_executable(path);
            }
            let inventory = components.inspect(&apk).await
                .context("could not inspect local APK components for tracker analysis")?;
            let analysis = analyze_trackers(&metadata, &inventory);
            if cli.json { print_json(&analysis)?; } else { print_apk_tracker_analysis(&analysis); }
        }
        Commands::ApkReport { apk, aapt_path, apksigner_path, output } => {
            let mut aapt = AaptClient::new();
            if let Some(path) = aapt_path.as_ref() {
                aapt = aapt.with_executable(path);
            }
            let metadata = aapt.inspect(&apk).await
                .context("could not inspect local APK metadata for audit report")?;

            let mut component_reader = AaptComponentClient::new();
            if let Some(path) = aapt_path {
                component_reader = component_reader.with_executable(path);
            }
            let components = component_reader.inspect(&apk).await
                .context("could not inspect local APK components for audit report")?;

            let mut signer = ApkSignerClient::new();
            if let Some(path) = apksigner_path {
                signer = signer.with_executable(path);
            }
            let signature = signer.verify(&apk).await
                .context("could not verify local APK signature for audit report")?;

            let permission_findings = assess_apk_manifest_permissions(&metadata);
            let component_exposure_findings = assess_component_exposure(&components);
            let report = ApkAuditReport {
                schema_version: "1.2.0",
                sdk_compatibility: analyze_sdk_compatibility(&metadata),
                tracker_analysis: analyze_trackers(&metadata, &components),
                permission_findings,
                component_exposure_findings,
                metadata,
                signature,
                components,
                scope: vec![
                    "Local APK metadata and manifest declarations only.",
                    "No APK code execution, device connection, ADB command, network access, or upload.",
                    "Permission declarations are not runtime grant state or proof of data access.",
                    "Permission sensitivity rules are conservative and non-exhaustive; unknown permissions remain unclassified.",
                    "Exported component findings are manifest indicators, not vulnerability or exploitability verdicts.",
                    "Application-level permission inheritance and runtime component reachability are not evaluated.",
                    "Signature verification does not establish publisher trust.",
                    "Tracker signatures are partial indicators, not proof of SDK activity or data transmission.",
                ],
            };
            let rendered = if cli.json {
                serde_json::to_string_pretty(&report)?
            } else {
                render_apk_audit_markdown(&report)
            };
            if let Some(path) = output {
                std::fs::write(&path, rendered.as_bytes())
                    .with_context(|| format!("could not write audit report to {}", path.display()))?;
                println!("Audit report written to {}", path.display());
            } else {
                println!("{rendered}");
            }
        }
        Commands::ApkSignature { apk, apksigner_path } => {
            let mut signer = ApkSignerClient::new();
            if let Some(path) = apksigner_path {
                signer = signer.with_executable(path);
            }
            let report = signer.verify(&apk).await
                .context("could not verify local APK signature with apksigner")?;
            if cli.json {
                print_json(&report)?;
            } else {
                print_apk_signature(&report);
            }
        }
        Commands::Analyze { serial } => {
            let device_id = DeviceId::new(serial).context("invalid device serial")?;
            let pack = bundled_baseline().context("could not load bundled knowledge baseline")?;
            let report = inspection
                .analyze_device(&device_id, &[pack], format!("scan-{}", current_unix_ms()))
                .await
                .context("could not analyze selected Android device")?;
            if cli.json {
                print_json(&report)?;
            } else {
                print_analysis(&report);
            }
        }
    }

    Ok(())
}

fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}


fn assess_component_exposure(inventory: &ApkComponentInventory) -> Vec<ApkComponentExposureFinding> {
    inventory.components.iter().map(|component| {
        let assessment = match (component.exported, component.permission.is_some()) {
            (Some(false), _) => ComponentExposureAssessment::NotExported,
            (Some(true), true) => ComponentExposureAssessment::ExportedWithComponentPermission,
            (Some(true), false) => ComponentExposureAssessment::ExportedPermissionInheritanceUnknown,
            (None, _) => ComponentExposureAssessment::ExportedStateUnknown,
        };
        ApkComponentExposureFinding {
            kind: component.kind.clone(),
            name: component.name.clone(),
            exported: component.exported,
            has_intent_filter: component.has_intent_filter,
            component_permission: component.permission.clone(),
            assessment,
        }
    }).collect()
}

fn assess_apk_manifest_permissions(metadata: &ApkMetadata) -> Vec<PermissionFinding> {
    let permissions = metadata.requested_permissions.iter().cloned().map(|name| AndroidPermission {
        name,
        requested: true,
        // An APK manifest cannot reveal whether Android granted this permission on a device.
        granted: None,
    }).collect();
    privacy::assess_permissions(permissions)
}

fn markdown_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_control() {
            if character == '\n' || character == '\r' {
                escaped.push(' ');
            }
        } else {
            if character == char::from(96) || matches!(character, '\\' | '*' | '_' | '{' | '}' | '[' | ']' | '<' | '>' | '#' | '+' | '-' | '.' | '!' | '|') {
                escaped.push('\\');
            }
            escaped.push(character);
        }
    }
    escaped
}

fn render_apk_audit_markdown(report: &ApkAuditReport) -> String {
    let metadata = &report.metadata;
    let mut output = String::new();
    output.push_str("# Local APK privacy audit\n\n");
    output.push_str(&format!("Report schema: {}\n\n", report.schema_version));
    output.push_str("## APK identity\n\n");
    output.push_str(&format!("- Package: {}\n", metadata.package_name.as_deref().map(markdown_escape).unwrap_or_else(|| "unknown".to_owned())));
    output.push_str(&format!("- Application: {}\n", metadata.application_label.as_deref().map(markdown_escape).unwrap_or_else(|| "unknown".to_owned())));
    output.push_str(&format!("- Version: {} ({})\n", metadata.version_name.as_deref().map(markdown_escape).unwrap_or_else(|| "unknown".to_owned()), metadata.version_code.as_deref().map(markdown_escape).unwrap_or_else(|| "unknown".to_owned())));
    output.push_str(&format!("- Minimum / target SDK: {} / {}\n", metadata.min_sdk.as_deref().map(markdown_escape).unwrap_or_else(|| "unknown".to_owned()), metadata.target_sdk.as_deref().map(markdown_escape).unwrap_or_else(|| "unknown".to_owned())));
    output.push_str(&format!("- Native ABIs: {}\n\n", if metadata.native_code.is_empty() { "unknown".to_owned() } else { metadata.native_code.iter().map(|value| markdown_escape(value)).collect::<Vec<_>>().join(", ") }));

    output.push_str("## Requested manifest permissions and sensitivity\n\n");
    if report.permission_findings.is_empty() {
        output.push_str("- None reported\n");
    } else {
        for finding in &report.permission_findings {
            output.push_str(&format!(
                "- **{}** — {:?} sensitivity, {:?} domain; grant state: unknown\n  - {}\n",
                markdown_escape(&finding.name),
                finding.sensitivity,
                finding.domain,
                markdown_escape(&finding.explanation)
            ));
        }
    }
    output.push_str("\nSensitivity labels describe declared capability exposure only. APK-only analysis cannot determine runtime grant state or actual permission use.\n");

    output.push_str("\n## Declared features\n\n");
    if metadata.features.is_empty() {
        output.push_str("- None reported\n");
    } else {
        for feature in &metadata.features {
            let name = feature.name.as_deref().or(feature.gl_es_version.as_deref()).unwrap_or("unknown");
            let required = match feature.required { Some(true) => "required", Some(false) => "optional", None => "not stated" };
            output.push_str(&format!("- {} — {} ({})\n", markdown_escape(name), required, markdown_escape(&feature.source)));
        }
    }

    output.push_str("\n## Signature verification\n\n");
    output.push_str(&format!("- Verified: {}\n- Signers: {}\n", report.signature.verified, report.signature.signer_count));
    for signer in &report.signature.signers {
        output.push_str(&format!("- Signer #{}: {}\n", signer.signer_index, signer.distinguished_name.as_deref().map(markdown_escape).unwrap_or_else(|| "certificate name unavailable".to_owned())));
        if let Some(digest) = signer.sha256_digest.as_deref() {
            output.push_str(&format!("  - SHA-256: {}\n", markdown_escape(digest)));
        }
    }

    output.push_str("\n## Manifest components\n\n");
    output.push_str(&format!("Scanned components: {}\n\n", report.components.components.len()));
    if report.components.components.is_empty() {
        output.push_str("- None reported\n");
    } else {
        for component in &report.components.components {
            output.push_str(&format!("- **{}** — {} (exported: {}, enabled: {}, intent filter: {})\n",
                markdown_escape(&component.kind), markdown_escape(&component.name),
                component.exported.map(|value| value.to_string()).unwrap_or_else(|| "unknown".to_owned()),
                component.enabled.map(|value| value.to_string()).unwrap_or_else(|| "unknown".to_owned()),
                component.has_intent_filter));
        }
    }

    output.push_str("\n## Exported component exposure review\n\n");
    if report.component_exposure_findings.is_empty() {
        output.push_str("- No component declarations were available for review\n");
    } else {
        for finding in &report.component_exposure_findings {
            let assessment = match finding.assessment {
                ComponentExposureAssessment::NotExported => "explicitly not exported",
                ComponentExposureAssessment::ExportedWithComponentPermission => "exported with a component-level permission declaration",
                ComponentExposureAssessment::ExportedPermissionInheritanceUnknown => "exported; application-level permission inheritance was not evaluated",
                ComponentExposureAssessment::ExportedStateUnknown => "exported state not explicitly declared",
            };
            output.push_str(&format!(
                "- **{}** — {} ({}; intent filter: {})\n",
                markdown_escape(&finding.kind),
                markdown_escape(&finding.name),
                assessment,
                finding.has_intent_filter
            ));
            if let Some(permission) = finding.component_permission.as_deref() {
                output.push_str(&format!("  - Component permission: {}\n", markdown_escape(permission)));
            }
        }
    }
    output.push_str("\nExported declarations identify an externally addressable manifest surface, not a vulnerability. A missing component-level permission may inherit an application-level permission, which this analysis does not inspect.\n");

    output.push_str("\n## SDK compatibility observations\n\n");
    for level in [report.sdk_compatibility.min_sdk.as_ref(), report.sdk_compatibility.target_sdk.as_ref()].into_iter().flatten() {
        output.push_str(&format!("- API {} ({})\n", level.api_level, level.android_release.as_deref().map(markdown_escape).unwrap_or_else(|| "release unknown".to_owned())));
    }
    if report.sdk_compatibility.observations.is_empty() {
        output.push_str("- No compatibility observations generated\n");
    } else {
        for observation in &report.sdk_compatibility.observations {
            output.push_str(&format!("- **{:?}**: {}\n", observation.code, markdown_escape(&observation.message)));
        }
    }

    output.push_str("\n## Known SDK manifest indicators\n\n");
    output.push_str(&format!("Catalog version: {}\nMatches: {}\n\n", markdown_escape(&report.tracker_analysis.catalog_version), report.tracker_analysis.matches.len()));
    if report.tracker_analysis.matches.is_empty() {
        output.push_str("- No bundled signatures matched; this does not mean the APK is tracker-free\n");
    } else {
        for item in &report.tracker_analysis.matches {
            output.push_str(&format!("- **{}** — {:?}, {}% indicator-match confidence\n", markdown_escape(&item.name), item.category, item.confidence));
            for evidence in &item.evidence {
                output.push_str(&format!("  - {} ({})\n", markdown_escape(&evidence.declared_component), markdown_escape(&evidence.component_kind)));
            }
        }
    }

    output.push_str("\n## Scope and limitations\n\n");
    for limitation in &report.scope {
        output.push_str(&format!("- {}\n", markdown_escape(limitation)));
    }
    for limitation in &report.tracker_analysis.limitations {
        output.push_str(&format!("- {}\n", markdown_escape(limitation)));
    }
    output.push_str("\nThis report is static evidence from local tools. It is not a malware verdict, runtime behavior trace, or publisher trust assessment.\n");
    output
}

fn print_analysis(report: &DeviceAnalysisReport) {
    use clean_your_phone_knowledge::ProfileResolution;
    match &report.profile {
        ProfileResolution::Matched { profile, score } => println!("Device profile: {} (match score {})", profile.display_name, score),
        ProfileResolution::Ambiguous { profiles } => println!("Device profile: ambiguous ({} matching profiles)", profiles.len()),
        ProfileResolution::NoMatch => println!("Device profile: no reviewed exact match"),
    }
    println!("\nPACKAGE ANALYSIS");
    println!("{:<48} {:<20} {:<10} {:<8} PLAN", "PACKAGE", "CLASSIFICATION", "RISK", "CONF.");
    for finding in &report.findings {
        println!(
            "{:<48} {:<20} {:<10} {:<8} {}",
            truncate(&finding.package_name, 48),
            finding.classification.as_ref().map(|v| format!("{v:?}")).unwrap_or_else(|| format!("{:?}", finding.status)),
            finding.risk.map(|v| format!("{v:?}")).unwrap_or_else(|| "-".to_owned()),
            finding.confidence.map(|v| format!("{v}%")).unwrap_or_else(|| "-".to_owned()),
            if finding.plan_candidate { "proposed" } else { "-" }
        );
    }
    println!("\nPROPOSED PLAN: {} item(s)", report.cleanup_plan.items.len());
    for item in &report.cleanup_plan.items {
        println!("- {} — {} confidence, {:?} risk; approval required", item.package_name, item.confidence, item.risk);
    }
    println!("Plan is non-executable. No device changes were performed.");
}

fn print_json<T: Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn print_devices(devices: &[AndroidDevice]) {
    if devices.is_empty() {
        println!("No Android devices reported by ADB.");
        return;
    }

    println!("{:<28} {:<15} {:<24} MODEL", "SERIAL", "STATE", "PRODUCT");
    for device in devices {
        let state = format!("{:?}", device.state);
        println!(
            "{:<28} {:<15} {:<24} {}",
            truncate(device.id.as_str(), 28),
            truncate(&state, 15),
            truncate(device.product.as_deref().unwrap_or("-"), 24),
            device.model.as_deref().unwrap_or("-")
        );
    }
}

fn print_device_info(info: &AndroidDeviceInfo) {
    println!("Device serial: {}", info.id);
    print_optional("Manufacturer", info.manufacturer.as_deref());
    print_optional("Model", info.model.as_deref());
    print_optional("Product", info.product.as_deref());
    print_optional("Device codename", info.device.as_deref());
    print_optional("Android release", info.android_release.as_deref());
    let api_level = info.api_level.map(|level| level.to_string());
    print_optional("API level", api_level.as_deref());
    print_optional("Build ID", info.build_id.as_deref());
    print_optional("Security patch", info.security_patch.as_deref());
    print_optional("Build fingerprint", info.build_fingerprint.as_deref());

    if !info.supports_minimum_api(30) {
        println!("Compatibility: Android 11 / API 30 support was not confirmed.");
    }
}

fn print_optional(label: &str, value: Option<&str>) {
    println!("{label}: {}", value.unwrap_or("unknown"));
}


fn print_apk_sdk_analysis(analysis: &ApkSdkAnalysis) {
    fn print_level(label: &str, level: Option<&clean_your_phone_apk::SdkLevel>) {
        match level {
            Some(level) => println!("{label}: API {} ({})", level.api_level, level.android_release.as_deref().unwrap_or("unknown Android release")),
            None => println!("{label}: unknown / not numeric"),
        }
    }
    print_level("Minimum SDK", analysis.min_sdk.as_ref());
    print_level("Target SDK", analysis.target_sdk.as_ref());
    println!("\nCOMPATIBILITY OBSERVATIONS ({})", analysis.observations.len());
    for observation in &analysis.observations { println!("- {:?}: {}", observation.code, observation.message); }
    println!("\nThese observations describe declared compatibility behavior, not vulnerabilities or proof of runtime behavior.");
}

fn print_apk_metadata(metadata: &ApkMetadata) {
    print_optional("Package", metadata.package_name.as_deref());
    print_optional("Application label", metadata.application_label.as_deref());
    print_optional("Version code", metadata.version_code.as_deref());
    print_optional("Version name", metadata.version_name.as_deref());
    print_optional("Minimum SDK", metadata.min_sdk.as_deref());
    print_optional("Target SDK", metadata.target_sdk.as_deref());
    print_optional("Launchable activity", metadata.launchable_activity.as_deref());
    println!("Native ABIs: {}", if metadata.native_code.is_empty() { "unknown".to_owned() } else { metadata.native_code.join(", ") });
    print_apk_features(&metadata.features);
    println!("\nREQUESTED MANIFEST PERMISSIONS ({})", metadata.requested_permissions.len());
    for permission in &metadata.requested_permissions {
        println!("- {permission}");
    }
    println!("\nManifest metadata describes declarations, not runtime grant state or actual access.");
}

fn print_apk_features(features: &[ApkFeature]) {
    println!("\nMANIFEST FEATURES ({})", features.len());
    if features.is_empty() {
        println!("No feature declarations were reported by aapt.");
        return;
    }
    for feature in features {
        let name = feature.name.as_deref().unwrap_or("OpenGL ES");
        let requirement = match feature.required {
            Some(true) => "required",
            Some(false) => "optional",
            None => "not stated",
        };
        println!("- {name}: {requirement} ({})", feature.source);
        if let Some(version) = feature.gl_es_version.as_deref() {
            println!("  OpenGL ES version: {version}");
        }
    }
    println!("Feature declarations describe compatibility/filtering metadata, not proof that hardware is present or currently usable.");
}

fn print_apk_components(inventory: &ApkComponentInventory) {
    println!("APK MANIFEST COMPONENTS ({})", inventory.components.len());
    for component in &inventory.components {
        println!("\n{}: {}", component.kind, component.name);
        println!("  Exported: {}", component.exported.map(|value| value.to_string()).unwrap_or_else(|| "unknown / not declared".to_owned()));
        println!("  Enabled: {}", component.enabled.map(|value| value.to_string()).unwrap_or_else(|| "unknown / not declared".to_owned()));
        print_optional("  Permission", component.permission.as_deref());
        println!("  Has intent filter: {}", component.has_intent_filter);
    }
    println!("\nManifest declarations are not proof of runtime reachability or exploitability. Exported is reported only when explicitly declared; platform defaults are not inferred.");
}

fn print_apk_tracker_analysis(analysis: &TrackerAnalysis) {
    println!("Tracker signature catalog: {}", analysis.catalog_version);
    print_optional("APK package", analysis.package_name.as_deref());
    println!("Manifest components scanned: {}", analysis.scanned_components);
    println!("SDK indicators: {}", analysis.matches.len());
    for item in &analysis.matches {
        println!("\n{} — {:?} ({}% match confidence)", item.name, item.category, item.confidence);
        println!("Signature: {}", item.signature_id);
        for evidence in &item.evidence {
            println!("  - {} ({})", evidence.declared_component, evidence.component_kind);
        }
    }
    if analysis.matches.is_empty() {
        println!("No bundled tracker SDK component signatures matched.");
    }
    println!("\nLimitations:");
    for limitation in &analysis.limitations { println!("- {limitation}"); }
    println!("A signature match is not proof of SDK activity, malicious behavior, or data transmission.");
}

fn print_apk_signature(report: &ApkSignatureReport) {
    println!("Signature verification: {}", if report.verified { "verified" } else { "not verified" });
    println!("Signer count: {}", report.signer_count);
    for scheme in &report.schemes {
        println!("Scheme {}: {}", scheme.name, if scheme.verified { "verified" } else { "not verified" });
    }
    for signer in &report.signers {
        println!("\nSigner #{}", signer.signer_index);
        print_optional("  Certificate DN", signer.distinguished_name.as_deref());
        print_optional("  SHA-256", signer.sha256_digest.as_deref());
        print_optional("  SHA-1", signer.sha1_digest.as_deref());
        print_optional("  MD5", signer.md5_digest.as_deref());
    }
    println!("\nCertificate fingerprints identify the signing certificate; they do not establish publisher trust by themselves.");
}

fn print_app_ops(operations: &[AndroidAppOp]) {
    if operations.is_empty() {
        println!("No package-specific AppOps entries were reported.");
        return;
    }
    println!("{:<36} MODE", "APP OPERATION");
    for operation in operations {
        println!("{:<36} {}", truncate(&operation.operation, 36), operation.mode);
    }
    println!("\nAppOps modes describe Android policy state, not proof of actual app access.");
}

fn print_permissions(findings: &[clean_your_phone_app::privacy::PermissionFinding]) {
    if findings.is_empty() {
        println!("No permission entries were reported for this package.");
        return;
    }
    println!("{:<58} {:<9} {:<9} {:<13} DOMAIN", "PERMISSION", "REQUESTED", "GRANTED", "SENSITIVITY");
    for finding in findings {
        let requested = if finding.requested { "yes" } else { "no" };
        let granted = match finding.granted { Some(true) => "yes", Some(false) => "no", None => "unknown" };
        println!(
            "{:<58} {:<9} {:<9} {:<13} {:?}",
            truncate(&finding.name, 58),
            requested,
            granted,
            format!("{:?}", finding.sensitivity),
            finding.domain
        );
        println!("  {}", finding.explanation);
    }
    println!("\nPermission metadata is not evidence that the app accessed or transmitted data.");
}

fn print_packages(packages: &[AndroidPackage]) {
    if packages.is_empty() {
        println!("No packages were returned by the selected device.");
        return;
    }

    println!("{:<48} {:<10} APK PATH", "PACKAGE", "ORIGIN");
    for package in packages {
        println!(
            "{:<48} {:<10} {}",
            truncate(&package.package_name, 48),
            format!("{:?}", package.origin),
            package.apk_path.as_deref().unwrap_or("-")
        );
    }
    println!("\n{} package(s)", packages.len());
}

fn truncate(value: &str, max_chars: usize) -> String {
    let mut chars = value.chars();
    let truncated: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{truncated}…")
    } else {
        truncated
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_is_unicode_safe() {
        assert_eq!(truncate("مرحبا بالعالم", 5), "مرحبا…");
        assert_eq!(truncate("short", 10), "short");
    }

    #[test]
    fn apk_manifest_permissions_reuse_sensitivity_rules_without_inventing_grants() {
        let metadata = ApkMetadata {
            requested_permissions: vec![
                "android.permission.CAMERA".to_owned(),
                "android.permission.INTERNET".to_owned(),
                "com.vendor.permission.PRIVATE".to_owned(),
            ],
            ..ApkMetadata::default()
        };
        let findings = assess_apk_manifest_permissions(&metadata);
        assert_eq!(findings.len(), 3);
        let camera = findings.iter().find(|finding| finding.name == "android.permission.CAMERA").unwrap();
        assert_eq!(camera.sensitivity, clean_your_phone_app::privacy::PermissionSensitivity::High);
        assert_eq!(camera.granted, None);
        assert!(camera.requested);
        let internet = findings.iter().find(|finding| finding.name == "android.permission.INTERNET").unwrap();
        assert_eq!(internet.sensitivity, clean_your_phone_app::privacy::PermissionSensitivity::Moderate);
        let unknown = findings.iter().find(|finding| finding.name == "com.vendor.permission.PRIVATE").unwrap();
        assert_eq!(unknown.sensitivity, clean_your_phone_app::privacy::PermissionSensitivity::Unclassified);
        assert_eq!(unknown.granted, None);
    }

    #[test]
    fn component_exposure_review_preserves_unknown_and_permission_inheritance() {
        let inventory = ApkComponentInventory {
            components: vec![
                ApkComponent {
                    kind: "activity".to_owned(),
                    name: "com.example.PublicActivity".to_owned(),
                    exported: Some(true),
                    enabled: Some(true),
                    permission: None,
                    has_intent_filter: true,
                },
                ApkComponent {
                    kind: "service".to_owned(),
                    name: "com.example.ProtectedService".to_owned(),
                    exported: Some(true),
                    enabled: Some(true),
                    permission: Some("com.example.ACCESS".to_owned()),
                    has_intent_filter: false,
                },
                ApkComponent {
                    kind: "receiver".to_owned(),
                    name: "com.example.PrivateReceiver".to_owned(),
                    exported: Some(false),
                    enabled: Some(true),
                    permission: None,
                    has_intent_filter: false,
                },
                ApkComponent {
                    kind: "provider".to_owned(),
                    name: "com.example.UnknownProvider".to_owned(),
                    exported: None,
                    enabled: None,
                    permission: None,
                    has_intent_filter: false,
                },
            ],
        };
        let findings = assess_component_exposure(&inventory);
        assert_eq!(findings.len(), 4);
        assert_eq!(findings[0].assessment, ComponentExposureAssessment::ExportedPermissionInheritanceUnknown);
        assert!(findings[0].has_intent_filter);
        assert_eq!(findings[1].assessment, ComponentExposureAssessment::ExportedWithComponentPermission);
        assert_eq!(findings[2].assessment, ComponentExposureAssessment::NotExported);
        assert_eq!(findings[3].assessment, ComponentExposureAssessment::ExportedStateUnknown);
    }

    #[test]
    fn markdown_escape_neutralizes_untrusted_inline_values() {
        assert_eq!(markdown_escape("name|with"), "name\\|with");
    }

    #[test]
    fn doctor_report_explicitly_states_no_device_mutations() {
        let report = DoctorReport {
            adb_version: "Android Debug Bridge version 1.0.41".to_owned(),
            device_operations_performed: false,
        };
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(json["device_operations_performed"], false);
    }
}
