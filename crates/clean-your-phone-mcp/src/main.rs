use std::{env, path::PathBuf};

use anyhow::{Context, Result};
use clean_your_phone_adb::AdbClient;
use clean_your_phone_apk::{ApkInputAnalysis, analyze_apk_input};
use clean_your_phone_app::{
    InspectionService,
    repository_runtime::{RepositoryRuntimeConfig, refresh_production_repository},
    repository_storage::default_trust_database_path,
};
use clean_your_phone_core::{DeviceId, PackageName};
use clean_your_phone_knowledge::bundled_baseline;
use rmcp::{
    ErrorData as McpError, ServiceExt,
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, tool, tool_router,
    transport::stdio,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct DeviceArgs {
    /// Exact serial returned by list_devices. Never use a display label as an identifier.
    serial: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct PackagePermissionArgs {
    /// Exact serial returned by list_devices.
    serial: String,
    /// Validated Android application package identifier.
    package: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct PackageApkExtractionArgs {
    /// Exact serial returned by list_devices.
    serial: String,
    /// Validated Android application package identifier.
    package: String,
    /// Host directory under which a new package-specific directory will be created.
    destination: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct PackageApkAnalysisArgs {
    /// Exact serial returned by list_devices.
    serial: String,
    /// Validated Android application package identifier.
    package: String,
    /// Host directory under which a new package-specific directory will be created.
    destination: String,
    /// Optional path to the Android SDK Build Tools aapt executable.
    aapt_path: Option<String>,
}

#[derive(Serialize)]
struct DeviceApkAnalysisReport {
    extraction: clean_your_phone_adb::PackageApkExtraction,
    analysis: ApkInputAnalysis,
}

#[derive(Clone)]
struct CleanYourPhoneMcp {
    adb: AdbClient,
    inspection: InspectionService<AdbClient>,
}

impl CleanYourPhoneMcp {
    fn new(adb: AdbClient) -> Self {
        Self {
            inspection: InspectionService::new(adb.clone()),
            adb,
        }
    }
}

#[tool_router(server_handler)]
impl CleanYourPhoneMcp {
    #[tool(
        description = "Read-only discovery of Android devices currently reported by the local ADB server. Does not modify or configure devices."
    )]
    async fn list_devices(&self) -> Result<CallToolResult, McpError> {
        match self.inspection.discover_devices().await {
            Ok(devices) => Ok(json_tool_result(&devices)),
            Err(error) => Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "ADB device discovery failed: {error}"
            ))])),
        }
    }

    #[tool(
        description = "Read allow-listed Android build and product properties for one explicitly selected device using the read-only getprop query."
    )]
    async fn inspect_device(
        &self,
        Parameters(args): Parameters<DeviceArgs>,
    ) -> Result<CallToolResult, McpError> {
        let device_id = DeviceId::new(args.serial)
            .map_err(|error| McpError::invalid_params(error.to_string(), None))?;

        match self.inspection.inspect_device(&device_id).await {
            Ok(info) => Ok(json_tool_result(&info)),
            Err(error) => Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "Device inspection failed: {error}"
            ))])),
        }
    }

    #[tool(
        description = "Read-only inventory of installed package names and observable APK paths for one explicitly selected device. This invokes only the Android package-list query; it does not modify the device."
    )]
    async fn list_installed_packages(
        &self,
        Parameters(args): Parameters<DeviceArgs>,
    ) -> Result<CallToolResult, McpError> {
        let device_id = DeviceId::new(args.serial)
            .map_err(|error| McpError::invalid_params(error.to_string(), None))?;

        match self.inspection.inspect_packages(&device_id).await {
            Ok(packages) => Ok(json_tool_result(&packages)),
            Err(error) => Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "Package inventory failed: {error}"
            ))])),
        }
    }
    #[tool(
        description = "Read-only inspection of package-scoped Android AppOps modes for one explicitly selected package. Returns reported policy modes without changing them; mode metadata is not proof of actual data access."
    )]
    async fn inspect_package_app_ops(
        &self,
        Parameters(args): Parameters<PackagePermissionArgs>,
    ) -> Result<CallToolResult, McpError> {
        let device_id = DeviceId::new(args.serial)
            .map_err(|error| McpError::invalid_params(error.to_string(), None))?;
        let package_name = clean_your_phone_core::PackageName::new(args.package)
            .map_err(|error| McpError::invalid_params(error.to_string(), None))?;
        match self
            .inspection
            .inspect_package_app_ops(&device_id, &package_name)
            .await
        {
            Ok(operations) => Ok(json_tool_result(&operations)),
            Err(error) => Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "Package AppOps inspection failed: {error}"
            ))])),
        }
    }

    #[tool(
        description = "Read-only inspection of requested Android permissions and grant states for one explicitly selected package. Labels capability sensitivity locally; it does not prove app data access or transmission."
    )]
    async fn inspect_package_permissions(
        &self,
        Parameters(args): Parameters<PackagePermissionArgs>,
    ) -> Result<CallToolResult, McpError> {
        let device_id = DeviceId::new(args.serial)
            .map_err(|error| McpError::invalid_params(error.to_string(), None))?;
        let package_name = clean_your_phone_core::PackageName::new(args.package)
            .map_err(|error| McpError::invalid_params(error.to_string(), None))?;
        match self
            .inspection
            .inspect_package_permissions(&device_id, &package_name)
            .await
        {
            Ok(findings) => Ok(json_tool_result(&findings)),
            Err(error) => Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "Package permission inspection failed: {error}"
            ))])),
        }
    }

    #[tool(
        description = "Read-only extraction of all APK splits for one explicitly selected Android package into a newly created host directory. Uses validated pm path results and bounded streaming reads; never writes to the Android device. Requires an explicit host destination."
    )]
    async fn extract_package_apks(
        &self,
        Parameters(args): Parameters<PackageApkExtractionArgs>,
    ) -> Result<CallToolResult, McpError> {
        let device_id = DeviceId::new(args.serial)
            .map_err(|error| McpError::invalid_params(error.to_string(), None))?;
        let package_name = PackageName::new(args.package)
            .map_err(|error| McpError::invalid_params(error.to_string(), None))?;
        match self
            .adb
            .extract_package_apks(&device_id, &package_name, PathBuf::from(args.destination))
            .await
        {
            Ok(report) => Ok(json_tool_result(&report)),
            Err(error) => Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "Package APK extraction failed: {error}"
            ))])),
        }
    }

    #[tool(
        description = "Read-only workflow that extracts all APK splits for one explicitly selected package to a new host directory, then analyzes their manifests locally with aapt. The device is never modified; analysis failure is reported separately from successful extraction."
    )]
    async fn extract_and_analyze_package_apks(
        &self,
        Parameters(args): Parameters<PackageApkAnalysisArgs>,
    ) -> Result<CallToolResult, McpError> {
        let device_id = DeviceId::new(args.serial)
            .map_err(|error| McpError::invalid_params(error.to_string(), None))?;
        let package_name = PackageName::new(args.package)
            .map_err(|error| McpError::invalid_params(error.to_string(), None))?;
        let extraction = match self
            .adb
            .extract_package_apks(&device_id, &package_name, PathBuf::from(args.destination))
            .await
        {
            Ok(report) => report,
            Err(error) => {
                return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                    "Package APK extraction failed: {error}"
                ))]));
            }
        };
        let aapt_path = args.aapt_path.map(PathBuf::from);
        match analyze_apk_input(&extraction.destination, aapt_path.as_deref()).await {
            Ok(analysis) => Ok(json_tool_result(&DeviceApkAnalysisReport {
                extraction,
                analysis,
            })),
            Err(error) => Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "APK extraction succeeded, but local manifest analysis failed. Extracted files remain at {}. Analysis error: {error}",
                extraction.destination.display()
            ))])),
        }
    }

    #[tool(
        description = "Explicitly refresh signed repository trust metadata using server-configured HTTPS endpoints and the pinned production root. Performs network requests only when this tool is called; never activates knowledge packs or modifies an Android device. Requires CLEANYOURPHONE_TRUST_DATABASE and CLEANYOURPHONE_REPOSITORY_URL environment variables."
    )]
    async fn refresh_repository_metadata(&self) -> Result<CallToolResult, McpError> {
        let config = match configured_repository_runtime() {
            Ok(config) => config,
            Err(error) => return Ok(CallToolResult::error(vec![ContentBlock::text(error)])),
        };
        let now_unix = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(value) => value.as_secs(),
            Err(_) => {
                return Ok(CallToolResult::error(vec![ContentBlock::text(
                    "System clock is before the Unix epoch; repository refresh is blocked."
                        .to_owned(),
                )]));
            }
        };
        match refresh_production_repository(&config, now_unix).await {
            Ok(report) => Ok(json_tool_result(&report)),
            Err(error) => Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "Signed repository metadata refresh failed; no knowledge pack was activated: {error}"
            ))])),
        }
    }

    #[tool(
        description = "Read-only package intelligence analysis for one explicitly selected Android device. Returns classifications, provenance, dependency signals, and a non-executable cleanup proposal. Does not modify the device."
    )]
    async fn analyze_device_packages(
        &self,
        Parameters(args): Parameters<DeviceArgs>,
    ) -> Result<CallToolResult, McpError> {
        let device_id = DeviceId::new(args.serial)
            .map_err(|error| McpError::invalid_params(error.to_string(), None))?;
        let pack = match bundled_baseline() {
            Ok(pack) => pack,
            Err(error) => {
                return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                    "Could not load bundled knowledge baseline: {error}"
                ))]));
            }
        };
        let timestamp = current_unix_ms();
        match self
            .inspection
            .analyze_device(&device_id, &[pack], format!("mcp-scan-{timestamp}"))
            .await
        {
            Ok(report) => Ok(json_tool_result(&report)),
            Err(error) => Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "Package intelligence analysis failed: {error}"
            ))])),
        }
    }
}

fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn json_tool_result<T: Serialize>(value: &T) -> CallToolResult {
    match serde_json::to_value(value) {
        Ok(payload) => CallToolResult::structured(payload),
        Err(error) => CallToolResult::error(vec![ContentBlock::text(format!(
            "Could not serialize inspection result: {error}"
        ))]),
    }
}

fn configured_repository_runtime() -> Result<RepositoryRuntimeConfig, String> {
    let trust_database_override =
        env::var_os("CLEANYOURPHONE_TRUST_DATABASE").filter(|value| !value.is_empty());
    let restrict_parent_permissions = trust_database_override.is_none();
    let trust_database_path = match trust_database_override.filter(|value| !value.is_empty()) {
        Some(value) => PathBuf::from(value),
        None => default_trust_database_path()
            .map_err(|error| format!("could not resolve per-user trust database path: {error}"))?,
    };
    let repository_base_url = env::var("CLEANYOURPHONE_REPOSITORY_URL")
        .map_err(|_| "CLEANYOURPHONE_REPOSITORY_URL is not configured".to_owned())?;
    Ok(RepositoryRuntimeConfig {
        trust_database_path,
        repository_base_url,
        root_rotation_path: env::var("CLEANYOURPHONE_ROOT_ROTATIONS_PATH")
            .unwrap_or_else(|_| "trust/root-rotations.json".to_owned()),
        revocation_snapshot_path: env::var("CLEANYOURPHONE_REVOCATIONS_PATH")
            .unwrap_or_else(|_| "trust/revocations.json".to_owned()),
        repository_index_path: env::var("CLEANYOURPHONE_REPOSITORY_INDEX_PATH")
            .unwrap_or_else(|_| "index.json".to_owned()),
        restrict_parent_permissions,
    })
}

fn configured_adb() -> AdbClient {
    match env::var_os("CLEANYOURPHONE_ADB") {
        Some(path) if !path.is_empty() => AdbClient::new().with_executable(PathBuf::from(path)),
        _ => AdbClient::new(),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // Opt-in startup refresh is deliberately fail-closed and completes before the MCP
    // protocol starts. Normal startup remains offline unless the operator sets the flag.
    if matches!(
        env::var("CLEANYOURPHONE_REFRESH_ON_STARTUP").as_deref(),
        Ok("1")
    ) {
        let config = configured_repository_runtime().map_err(anyhow::Error::msg)?;
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .context("system clock is before the Unix epoch; startup trust refresh is blocked")?
            .as_secs();
        refresh_production_repository(&config, now_unix)
            .await
            .context("opt-in startup trust refresh failed; MCP server was not started")?;
    }

    // MCP stdio reserves stdout for protocol messages. Diagnostics must go to stderr.
    let service = CleanYourPhoneMcp::new(configured_adb())
        .serve(stdio())
        .await?;
    service.waiting().await?;
    Ok(())
}
