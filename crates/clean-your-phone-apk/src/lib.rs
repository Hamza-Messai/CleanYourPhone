//! Local, read-only APK metadata parsing.
//!
//! This crate parses the textual output of Android SDK Build Tools' `aapt dump badging`.
//! It does not execute APK code, contact devices, or upload files.

use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fmt};

/// Metadata observable from an APK's manifest using the local Android `aapt` tool.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApkMetadata {
    pub package_name: Option<String>,
    pub version_code: Option<String>,
    pub version_name: Option<String>,
    pub application_label: Option<String>,
    pub min_sdk: Option<String>,
    pub target_sdk: Option<String>,
    pub launchable_activity: Option<String>,
    /// Requested permission names, deduplicated and sorted.
    pub requested_permissions: Vec<String>,
    /// Native ABI names reported by aapt, if present.
    pub native_code: Vec<String>,
    /// Declared, optional, and permission-implied hardware/software features.
    pub features: Vec<ApkFeature>,
}

/// A feature declaration reported by `aapt dump badging`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct ApkFeature {
    pub name: Option<String>,
    pub gl_es_version: Option<String>,
    /// None for implied declarations whose required state is not explicit in badging output.
    pub required: Option<bool>,
    /// One of: explicit, explicit_optional, implied, or gl_es.
    pub source: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApkParseError {
    MissingPackageRecord,
    InvalidPackageName(String),
    TooManyFeatures,
}

impl fmt::Display for ApkParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPackageRecord => {
                formatter.write_str("aapt output did not contain a package record")
            }
            Self::InvalidPackageName(value) => write!(
                formatter,
                "aapt returned an invalid package identifier: {value}"
            ),
            Self::TooManyFeatures => {
                formatter.write_str("aapt reported more than 4096 feature declarations")
            }
        }
    }
}

impl std::error::Error for ApkParseError {}

/// Parses bounded textual output from `aapt dump badging`.
/// Unknown records and fields are ignored; permission values are retained as data only.
pub fn parse_badging(input: &str) -> Result<ApkMetadata, ApkParseError> {
    let mut metadata = ApkMetadata::default();
    let mut permissions = BTreeSet::new();
    let mut native_code = BTreeSet::new();
    let mut features = BTreeSet::new();

    for line in input.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if line.starts_with("package:") {
            let fields = parse_quoted_fields(line);
            let name = fields.get("name").cloned();
            if let Some(ref package) = name
                && !is_valid_package_name(package)
            {
                return Err(ApkParseError::InvalidPackageName(package.clone()));
            }
            metadata.package_name = name;
            metadata.version_code = fields.get("versionCode").cloned();
            metadata.version_name = fields.get("versionName").cloned();
        } else if let Some(value) = line.strip_prefix("application-label:") {
            metadata.application_label = parse_single_quoted(value);
        } else if let Some(value) = line.strip_prefix("sdkVersion:") {
            metadata.min_sdk = parse_single_quoted(value);
        } else if let Some(value) = line.strip_prefix("targetSdkVersion:") {
            metadata.target_sdk = parse_single_quoted(value);
        } else if line.starts_with("launchable-activity:") {
            metadata.launchable_activity = parse_quoted_fields(line).get("name").cloned();
        } else if line.starts_with("uses-permission:")
            || line.starts_with("uses-permission-sdk-23:")
        {
            let name = parse_quoted_fields(line).get("name").cloned().or_else(|| {
                line.split_once(':').and_then(|(_, value)| {
                    let value = value.trim_start();
                    value
                        .starts_with('\'')
                        .then(|| parse_single_quoted(value))
                        .flatten()
                })
            });
            if let Some(name) = name
                && name.len() <= 256
                && is_valid_package_name(&name)
            {
                permissions.insert(name);
            }
        } else if line.starts_with("uses-feature:")
            || line.starts_with("uses-feature-not-required:")
            || line.starts_with("uses-implied-feature:")
            || line.starts_with("uses-implied-feature-not-required:")
            || line.starts_with("uses-gl-es:")
        {
            let source = if line.starts_with("uses-feature-not-required:") {
                "explicit_optional"
            } else if line.starts_with("uses-implied-feature") {
                "implied"
            } else if line.starts_with("uses-gl-es:") {
                "gl_es"
            } else {
                "explicit"
            };
            let fields = parse_quoted_fields(line);
            let name = fields
                .get("name")
                .cloned()
                .or_else(|| {
                    if source == "explicit" || source == "explicit_optional" || source == "implied"
                    {
                        line.split_once(':').and_then(|(_, value)| {
                            let value = value.trim_start();
                            value
                                .starts_with('\'')
                                .then(|| parse_single_quoted(value))
                                .flatten()
                        })
                    } else {
                        None
                    }
                })
                .filter(|value| {
                    !value.is_empty()
                        && value.len() <= 256
                        && value.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                        })
                });
            let gl_es_version = fields
                .get("glEsVersion")
                .cloned()
                .or_else(|| {
                    (source == "gl_es")
                        .then(|| {
                            line.split_once(':')
                                .and_then(|(_, value)| parse_single_quoted(value))
                        })
                        .flatten()
                })
                .filter(|value| {
                    !value.is_empty()
                        && value.len() <= 32
                        && value
                            .bytes()
                            .all(|byte| byte.is_ascii_hexdigit() || byte == b'x')
                });
            if name.is_some() || gl_es_version.is_some() {
                let required = match source {
                    "explicit" => Some(true),
                    "explicit_optional" => Some(false),
                    _ => None,
                };
                features.insert(ApkFeature {
                    name,
                    gl_es_version,
                    required,
                    source: source.to_owned(),
                });
                if features.len() > 4096 {
                    return Err(ApkParseError::TooManyFeatures);
                }
            }
        } else if let Some(value) = line.strip_prefix("native-code:") {
            for abi in value.split('\'').filter(|part| !part.is_empty()) {
                if abi.len() <= 64
                    && abi
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
                {
                    native_code.insert(abi.to_owned());
                }
            }
        }
    }

    if metadata.package_name.is_none() {
        return Err(ApkParseError::MissingPackageRecord);
    }
    metadata.requested_permissions = permissions.into_iter().collect();
    metadata.native_code = native_code.into_iter().collect();
    metadata.features = features.into_iter().collect();
    Ok(metadata)
}

fn parse_quoted_fields(line: &str) -> std::collections::BTreeMap<String, String> {
    let mut fields = std::collections::BTreeMap::new();
    let bytes = line.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let start = index;
        while index < bytes.len() && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
        {
            index += 1;
        }
        if index == start || index >= bytes.len() || bytes[index] != b'=' {
            index = index.saturating_add(1);
            continue;
        }
        let key = &line[start..index];
        index += 1;
        if index >= bytes.len() || bytes[index] != b'\'' {
            continue;
        }
        index += 1;
        let value_start = index;
        while index < bytes.len() && bytes[index] != b'\'' {
            index += 1;
        }
        if index < bytes.len() {
            fields.insert(key.to_owned(), line[value_start..index].to_owned());
        }
        index = index.saturating_add(1);
    }
    fields
}

fn parse_single_quoted(value: &str) -> Option<String> {
    let start = value.find('\'')? + 1;
    let end = value[start..].find('\'')? + start;
    Some(value[start..end].to_owned())
}

fn is_valid_package_name(value: &str) -> bool {
    value.len() <= 255
        && value.split('.').count() >= 2
        && value.split('.').all(|segment| {
            !segment.is_empty()
                && segment.as_bytes()[0].is_ascii_alphabetic()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_manifest_metadata_and_deduplicates_permissions() {
        let input = concat!(
            "package: name='org.example.app' versionCode='42' versionName='2.4.1'\n",
            "application-label:'Example App'\n",
            "sdkVersion:'23'\n",
            "targetSdkVersion:'35'\n",
            "launchable-activity: name='org.example.app.MainActivity'\n",
            "uses-permission: name='android.permission.CAMERA'\n",
            "uses-permission: name='android.permission.CAMERA'\n",
            "uses-permission-sdk-23: name='android.permission.RECORD_AUDIO'\n",
            "native-code: 'arm64-v8a' 'armeabi-v7a'\n",
            "uses-feature: name='android.hardware.camera'\n",
            "uses-feature-not-required: name='android.hardware.camera.autofocus'\n",
            "uses-implied-feature: name='android.hardware.location.gps' reason='permission'\n",
            "uses-gl-es: '0x00030000'\n",
        );
        let metadata = parse_badging(input).unwrap();
        assert_eq!(metadata.package_name.as_deref(), Some("org.example.app"));
        assert_eq!(metadata.version_code.as_deref(), Some("42"));
        assert_eq!(metadata.target_sdk.as_deref(), Some("35"));
        assert_eq!(metadata.requested_permissions.len(), 2);
        assert_eq!(metadata.native_code, vec!["arm64-v8a", "armeabi-v7a"]);
        assert_eq!(metadata.features.len(), 4);
        assert!(
            metadata
                .features
                .iter()
                .any(
                    |feature| feature.name.as_deref() == Some("android.hardware.camera")
                        && feature.required == Some(true)
                )
        );
        assert!(
            metadata
                .features
                .iter()
                .any(|feature| feature.name.as_deref()
                    == Some("android.hardware.camera.autofocus")
                    && feature.required == Some(false))
        );
        assert!(
            metadata
                .features
                .iter()
                .any(
                    |feature| feature.gl_es_version.as_deref() == Some("0x00030000")
                        && feature.source == "gl_es"
                        && feature.required.is_none()
                )
        );
        assert!(
            metadata
                .features
                .iter()
                .any(|feature| feature.source == "implied" && feature.required.is_none())
        );
    }

    #[test]
    fn parses_legacy_aapt_unkeyed_feature_and_permission_records() {
        let parsed = parse_badging(concat!(
            "package: name='org.example.app'\n",
            "uses-feature:'android.hardware.camera'\n",
            "uses-gl-es: '0x00020000'\n",
            "uses-permission:'android.permission.CAMERA'\n",
        ))
        .unwrap();
        assert!(
            parsed
                .features
                .iter()
                .any(|feature| feature.name.as_deref() == Some("android.hardware.camera"))
        );
        assert!(
            parsed
                .features
                .iter()
                .any(|feature| feature.gl_es_version.as_deref() == Some("0x00020000"))
        );
        assert_eq!(
            parsed.requested_permissions,
            vec!["android.permission.CAMERA"]
        );
    }

    #[test]
    fn ignores_malformed_feature_records_without_inventing_values() {
        let parsed = parse_badging(concat!(
            "package: name='org.example.app'\n",
            "uses-feature: name='bad feature name'\n",
            "uses-feature: unknown='value'\n",
        ))
        .unwrap();
        assert!(parsed.features.is_empty());
    }

    #[test]
    fn rejects_missing_or_invalid_package_record() {
        assert_eq!(
            parse_badging("application-label:'No package'"),
            Err(ApkParseError::MissingPackageRecord)
        );
        assert_eq!(
            parse_badging("package: name='bad;name' versionCode='1'"),
            Err(ApkParseError::InvalidPackageName("bad;name".into()))
        );
    }

    #[test]
    fn ignores_unknown_lines_and_preserves_custom_permission_records() {
        let parsed = parse_badging("package: name='org.example.app'\nunknown-record: value\nuses-permission: name='com.vendor.permission'\n").unwrap();
        assert_eq!(parsed.requested_permissions, vec!["com.vendor.permission"]);
    }
}

/// Errors from invoking the local Android SDK `aapt` metadata reader.
#[derive(Debug)]
pub enum AaptError {
    Io(std::io::Error),
    ToolNotFound(String),
    TimedOut,
    OutputLimitExceeded,
    InputTooLarge { actual_bytes: u64, limit_bytes: u64 },
    Failed(String),
    Parse(ApkParseError),
}

impl fmt::Display for AaptError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "aapt I/O error: {error}"),
            Self::ToolNotFound(path) => write!(formatter, "aapt executable not found: {path}"),
            Self::TimedOut => formatter.write_str("aapt metadata inspection timed out"),
            Self::OutputLimitExceeded => {
                formatter.write_str("aapt output exceeded the configured size limit")
            }
            Self::InputTooLarge {
                actual_bytes,
                limit_bytes,
            } => write!(
                formatter,
                "APK input size {actual_bytes} bytes exceeds the {limit_bytes} byte limit"
            ),
            Self::Failed(stderr) => write!(formatter, "aapt failed: {stderr}"),
            Self::Parse(error) => write!(formatter, "could not parse aapt badging output: {error}"),
        }
    }
}

impl std::error::Error for AaptError {}

impl From<ApkParseError> for AaptError {
    fn from(error: ApkParseError) -> Self {
        Self::Parse(error)
    }
}

/// Executes the local Android SDK Build Tools `aapt dump badging` command.
/// The APK is treated as untrusted input; no APK code is executed and no network is used.
#[derive(Clone, Debug)]
pub struct AaptClient {
    executable: std::path::PathBuf,
    timeout: std::time::Duration,
    output_limit: usize,
    max_apk_bytes: u64,
}

impl Default for AaptClient {
    fn default() -> Self {
        Self::new()
    }
}

impl AaptClient {
    pub fn new() -> Self {
        Self {
            executable: std::path::PathBuf::from("aapt"),
            timeout: std::time::Duration::from_secs(30),
            output_limit: 4 * 1024 * 1024,
            max_apk_bytes: 1024 * 1024 * 1024,
        }
    }

    pub fn with_executable(mut self, path: impl AsRef<std::path::Path>) -> Self {
        self.executable = path.as_ref().to_path_buf();
        self
    }

    pub fn with_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_output_limit(mut self, bytes: usize) -> Self {
        self.output_limit = bytes;
        self
    }

    /// Sets the maximum accepted APK file size (default: 1 GiB).
    pub fn with_max_apk_bytes(mut self, bytes: u64) -> Self {
        self.max_apk_bytes = bytes;
        self
    }

    pub async fn inspect(
        &self,
        apk_path: impl AsRef<std::path::Path>,
    ) -> Result<ApkMetadata, AaptError> {
        use std::process::Stdio;
        use tokio::{
            io::{AsyncRead, AsyncReadExt},
            process::Command,
            time::timeout,
        };

        let path = std::fs::canonicalize(apk_path).map_err(AaptError::Io)?;
        let file_metadata = std::fs::metadata(&path).map_err(AaptError::Io)?;
        if !file_metadata.is_file() {
            return Err(AaptError::Failed(
                "input path is not a regular file".to_owned(),
            ));
        }
        if file_metadata.len() > self.max_apk_bytes {
            return Err(AaptError::InputTooLarge {
                actual_bytes: file_metadata.len(),
                limit_bytes: self.max_apk_bytes,
            });
        }

        let mut command = Command::new(&self.executable);
        command
            .arg("dump")
            .arg("badging")
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = command.spawn().map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                AaptError::ToolNotFound(self.executable.display().to_string())
            } else {
                AaptError::Io(error)
            }
        })?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| AaptError::Failed("stdout pipe unavailable".into()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| AaptError::Failed("stderr pipe unavailable".into()))?;
        let limit = self.output_limit;

        async fn read_bounded<R: AsyncRead + Unpin>(
            mut reader: R,
            limit: usize,
        ) -> Result<Vec<u8>, AaptError> {
            let mut result = Vec::new();
            let mut buffer = [0_u8; 8192];
            loop {
                let count = reader.read(&mut buffer).await.map_err(AaptError::Io)?;
                if count == 0 {
                    break;
                }
                if result.len().saturating_add(count) > limit {
                    return Err(AaptError::OutputLimitExceeded);
                }
                result.extend_from_slice(&buffer[..count]);
            }
            Ok(result)
        }

        let execution = async {
            tokio::try_join!(
                async { child.wait().await.map_err(AaptError::Io) },
                read_bounded(stdout, limit),
                read_bounded(stderr, limit)
            )
        };
        let (status, output, errors) = timeout(self.timeout, execution)
            .await
            .map_err(|_| AaptError::TimedOut)??;
        if !status.success() {
            return Err(AaptError::Failed(
                String::from_utf8_lossy(&errors).trim().to_owned(),
            ));
        }
        let text =
            String::from_utf8(output).map_err(|error| AaptError::Failed(error.to_string()))?;
        parse_badging(&text).map_err(AaptError::Parse)
    }
}

mod signing;
pub use signing::{
    ApkSignatureReport, ApkSignatureScheme, ApkSignerCertificate, ApkSignerClient, ApkSignerError,
    parse_apksigner_output,
};

mod components;
pub use components::{
    AaptComponentClient, ApkApplicationConfig, ApkComponent, ApkComponentError,
    ApkComponentInventory, parse_component_inventory,
};

mod sdk;
pub use sdk::{
    ApkSdkAnalysis, SdkLevel, SdkObservation, SdkObservationCode, analyze_sdk_compatibility,
};

mod trackers;
pub use trackers::{
    TRACKER_CATALOG_VERSION, TrackerAnalysis, TrackerCategory, TrackerEvidence, TrackerMatch,
    analyze_trackers,
};

mod apk_set;
pub use apk_set::{
    ApkSetEntry, ApkSetEntryRole, ApkSetError, ApkSetInventory, inspect_apk_set, parse_apk_set_zip,
};

mod apk_set_analysis;
pub use apk_set_analysis::{
    ApkSetAnalysis, ApkSetAnalysisError, ApkSetIdentityFinding, ApkSetManifest, analyze_apk_set,
};

mod apk_import;
pub use apk_import::{
    ApkInputEntry, ApkInputError, ApkInputInventory, ApkInputKind, inspect_apk_input,
};

mod apk_input_analysis;
pub use apk_input_analysis::{ApkInputAnalysis, ApkInputAnalysisError, analyze_apk_input};
