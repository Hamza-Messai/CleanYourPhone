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
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApkParseError {
    MissingPackageRecord,
    InvalidPackageName(String),
}

impl fmt::Display for ApkParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPackageRecord => formatter.write_str("aapt output did not contain a package record"),
            Self::InvalidPackageName(value) => write!(formatter, "aapt returned an invalid package identifier: {value}"),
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

    for line in input.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if line.starts_with("package:") {
            let fields = parse_quoted_fields(line);
            let name = fields.get("name").cloned();
            if let Some(ref package) = name {
                if !is_valid_package_name(package) {
                    return Err(ApkParseError::InvalidPackageName(package.clone()));
                }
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
        } else if line.starts_with("uses-permission:") || line.starts_with("uses-permission-sdk-23:") {
            if let Some(name) = parse_quoted_fields(line).get("name") {
                if name.len() <= 256 && name.starts_with("android.permission.") {
                    permissions.insert(name.clone());
                }
            }
        } else if let Some(value) = line.strip_prefix("native-code:") {
            for abi in value.split('\'').filter(|part| !part.is_empty()) {
                if abi.len() <= 64 && abi.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-') {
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
    Ok(metadata)
}

fn parse_quoted_fields(line: &str) -> std::collections::BTreeMap<String, String> {
    let mut fields = std::collections::BTreeMap::new();
    let bytes = line.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let start = index;
        while index < bytes.len() && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_') { index += 1; }
        if index == start || index >= bytes.len() || bytes[index] != b'=' { index = index.saturating_add(1); continue; }
        let key = &line[start..index];
        index += 1;
        if index >= bytes.len() || bytes[index] != b'\'' { continue; }
        index += 1;
        let value_start = index;
        while index < bytes.len() && bytes[index] != b'\'' { index += 1; }
        if index <= bytes.len() {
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
                && segment.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_manifest_metadata_and_deduplicates_permissions() {
        let input = concat!(
            "package: name='org.example.app' versionCode='42' versionName='2.4.1'\\n",
            "application-label:'Example App'\\n",
            "sdkVersion:'23'\\n",
            "targetSdkVersion:'35'\\n",
            "launchable-activity: name='org.example.app.MainActivity'\\n",
            "uses-permission: name='android.permission.CAMERA'\\n",
            "uses-permission: name='android.permission.CAMERA'\\n",
            "uses-permission-sdk-23: name='android.permission.RECORD_AUDIO'\\n",
            "native-code: 'arm64-v8a' 'armeabi-v7a'\\n",
        );
        let metadata = parse_badging(input).unwrap();
        assert_eq!(metadata.package_name.as_deref(), Some("org.example.app"));
        assert_eq!(metadata.version_code.as_deref(), Some("42"));
        assert_eq!(metadata.target_sdk.as_deref(), Some("35"));
        assert_eq!(metadata.requested_permissions.len(), 2);
        assert_eq!(metadata.native_code, vec!["arm64-v8a", "armeabi-v7a"]);
    }

    #[test]
    fn rejects_missing_or_invalid_package_record() {
        assert_eq!(parse_badging("application-label:'No package'"), Err(ApkParseError::MissingPackageRecord));
        assert_eq!(parse_badging("package: name='bad;name' versionCode='1'"), Err(ApkParseError::InvalidPackageName("bad;name".into())));
    }

    #[test]
    fn ignores_unknown_lines_and_unsupported_permission_records() {
        let parsed = parse_badging("package: name='org.example.app'\\nunknown-record: value\\nuses-permission: name='com.vendor.permission'\\n").unwrap();
        assert!(parsed.requested_permissions.is_empty());
    }
}
