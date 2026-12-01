//! Unified local manifest analysis for standalone APKs, APK Set archives, and split directories.
//! All inputs are treated as untrusted data; APK code is never executed.

use crate::{
    AaptClient, AaptComponentClient, ApkInputError, ApkInputKind, ApkSetAnalysisError,
    ApkSetEntryRole, ApkSetIdentityFinding, ApkSetManifest, analyze_apk_set,
    analyze_sdk_compatibility, analyze_trackers, inspect_apk_input,
};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApkInputAnalysis {
    pub kind: ApkInputKind,
    pub source: String,
    pub apk_count: usize,
    pub manifests: Vec<ApkSetManifest>,
    pub identity_findings: Vec<ApkSetIdentityFinding>,
    pub limitations: Vec<String>,
}

#[derive(Debug)]
pub enum ApkInputAnalysisError {
    Inventory(ApkInputError),
    Archive(ApkSetAnalysisError),
    Io(String),
    UnsafePath(String),
    Tool(String),
}
impl fmt::Display for ApkInputAnalysisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inventory(error) => write!(f, "APK input inventory failed: {error}"),
            Self::Archive(error) => write!(f, "APK Set manifest analysis failed: {error}"),
            Self::Io(error) => write!(f, "APK input analysis I/O error: {error}"),
            Self::UnsafePath(path) => {
                write!(f, "APK path changed or escaped the selected input: {path}")
            }
            Self::Tool(error) => write!(f, "APK manifest tool failed: {error}"),
        }
    }
}
impl std::error::Error for ApkInputAnalysisError {}

fn identity_findings(manifests: &[ApkSetManifest]) -> Vec<ApkSetIdentityFinding> {
    let baseline = manifests
        .iter()
        .find(|item| item.role == ApkSetEntryRole::Base)
        .or_else(|| {
            manifests
                .iter()
                .find(|item| item.role == ApkSetEntryRole::Standalone)
        })
        .or_else(|| manifests.first());
    let mut findings = Vec::new();
    if let Some(base) = baseline {
        for item in manifests.iter().filter(|item| item.path != base.path) {
            for (field, expected, observed) in [
                (
                    "package_name",
                    base.metadata.package_name.as_deref(),
                    item.metadata.package_name.as_deref(),
                ),
                (
                    "version_code",
                    base.metadata.version_code.as_deref(),
                    item.metadata.version_code.as_deref(),
                ),
            ] {
                if let (Some(expected), Some(observed)) = (expected, observed) {
                    if expected != observed {
                        findings.push(ApkSetIdentityFinding {
                            field: field.to_owned(),
                            expected: expected.to_owned(),
                            observed: observed.to_owned(),
                            path: item.path.clone(),
                        });
                    }
                }
            }
        }
    }
    findings
}

/// Analyze a selected local APK, .apks archive, or split-APK directory with local aapt.
/// APK Set archives retain their existing bounded temporary-extraction implementation.
pub async fn analyze_apk_input(
    input: impl AsRef<Path>,
    aapt_executable: Option<&Path>,
) -> Result<ApkInputAnalysis, ApkInputAnalysisError> {
    let input = input.as_ref();
    let inventory = inspect_apk_input(input).map_err(ApkInputAnalysisError::Inventory)?;

    if inventory.kind == ApkInputKind::ApkSetArchive {
        let report = analyze_apk_set(input, aapt_executable)
            .await
            .map_err(ApkInputAnalysisError::Archive)?;
        return Ok(ApkInputAnalysis {
            kind: inventory.kind,
            source: inventory.source,
            apk_count: report.apk_count,
            manifests: report.manifests,
            identity_findings: report.identity_findings,
            limitations: report.limitations,
        });
    }

    let root = if inventory.kind == ApkInputKind::SplitDirectory {
        Some(
            std::fs::canonicalize(input)
                .map_err(|error| ApkInputAnalysisError::Io(error.to_string()))?,
        )
    } else {
        None
    };

    let mut metadata_client = AaptClient::new();
    let mut component_client = AaptComponentClient::new();
    if let Some(executable) = aapt_executable {
        metadata_client = metadata_client.with_executable(executable);
        component_client = component_client.with_executable(executable);
    }

    let mut manifests = Vec::with_capacity(inventory.apk_count);
    for entry in &inventory.entries {
        let candidate = match &root {
            Some(directory) => directory.join(PathBuf::from(&entry.path)),
            None => PathBuf::from(&entry.path),
        };
        let canonical = std::fs::canonicalize(&candidate)
            .map_err(|error| ApkInputAnalysisError::Io(error.to_string()))?;
        if let Some(directory) = &root {
            if !canonical.starts_with(directory) {
                return Err(ApkInputAnalysisError::UnsafePath(
                    candidate.display().to_string(),
                ));
            }
        }
        let metadata_fs = std::fs::symlink_metadata(&candidate)
            .map_err(|error| ApkInputAnalysisError::Io(error.to_string()))?;
        if metadata_fs.file_type().is_symlink() || !metadata_fs.is_file() {
            return Err(ApkInputAnalysisError::UnsafePath(
                candidate.display().to_string(),
            ));
        }

        let metadata = metadata_client
            .inspect(&canonical)
            .await
            .map_err(|error| ApkInputAnalysisError::Tool(error.to_string()))?;
        let components = component_client
            .inspect(&canonical)
            .await
            .map_err(|error| ApkInputAnalysisError::Tool(error.to_string()))?;
        manifests.push(ApkSetManifest {
            path: entry.path.clone(),
            role: entry.role,
            sdk_compatibility: analyze_sdk_compatibility(&metadata),
            tracker_analysis: analyze_trackers(&metadata, &components),
            metadata,
            components,
        });
    }

    let mut limitations = vec![
        "Manifest analysis is static local inspection; APK code is never executed.".to_owned(),
        "Package and version mismatches are reported only when both values are present.".to_owned(),
        "Manifest declarations do not establish runtime grants, behavior, or installability."
            .to_owned(),
        "No APK files are copied, moved, or modified.".to_owned(),
        "No Android device, ADB command, network, upload, or telemetry is used.".to_owned(),
    ];
    if inventory.kind == ApkInputKind::SplitDirectory {
        limitations.push(
            "Directory traversal inherits the inventory limits and rejects symbolic links."
                .to_owned(),
        );
        limitations.push("Split completeness and installability are not verified.".to_owned());
    }

    Ok(ApkInputAnalysis {
        kind: inventory.kind,
        source: inventory.source,
        apk_count: manifests.len(),
        identity_findings: identity_findings(&manifests),
        manifests,
        limitations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ApkComponentInventory, ApkMetadata, ApkSdkAnalysis, TrackerAnalysis};

    fn manifest(path: &str, role: ApkSetEntryRole, package: &str, version: &str) -> ApkSetManifest {
        let metadata = ApkMetadata {
            package_name: Some(package.to_owned()),
            version_code: Some(version.to_owned()),
            ..ApkMetadata::default()
        };
        ApkSetManifest {
            path: path.to_owned(),
            role,
            sdk_compatibility: ApkSdkAnalysis {
                min_sdk: None,
                target_sdk: None,
                observations: Vec::new(),
            },
            tracker_analysis: TrackerAnalysis {
                catalog_version: String::new(),
                package_name: None,
                scanned_components: 0,
                matches: Vec::new(),
                limitations: Vec::new(),
            },
            metadata,
            components: ApkComponentInventory::default(),
        }
    }

    #[test]
    fn compares_split_identity_against_base_and_preserves_unknown_values() {
        let manifests = vec![
            manifest("base.apk", ApkSetEntryRole::Base, "org.example.app", "7"),
            manifest(
                "split_config.en.apk",
                ApkSetEntryRole::Split,
                "org.example.app",
                "8",
            ),
            manifest(
                "split_config.xx.apk",
                ApkSetEntryRole::Split,
                "org.other.app",
                "7",
            ),
        ];
        let findings = identity_findings(&manifests);
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .any(|item| item.field == "version_code" && item.path == "split_config.en.apk")
        );
        assert!(
            findings
                .iter()
                .any(|item| item.field == "package_name" && item.path == "split_config.xx.apk")
        );
    }

    #[test]
    fn uses_standalone_as_identity_baseline_when_base_is_absent() {
        let manifests = vec![
            manifest(
                "standalone.apk",
                ApkSetEntryRole::Standalone,
                "org.example.app",
                "1",
            ),
            manifest("other.apk", ApkSetEntryRole::Other, "org.example.app", "2"),
        ];
        let findings = identity_findings(&manifests);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].field, "version_code");
    }
}
