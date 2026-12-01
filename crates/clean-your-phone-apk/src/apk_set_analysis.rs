//! Bounded, local-only manifest analysis for APK Set archives.
//! Entries are extracted one at a time to generated temporary files, inspected, and removed.

use crate::{
    AaptClient, AaptComponentClient, ApkComponentInventory, ApkMetadata, ApkSdkAnalysis,
    ApkSetEntryRole, ApkSetError, TrackerAnalysis, analyze_sdk_compatibility, analyze_trackers,
    inspect_apk_set,
};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

const MAX_EXTRACTED_APK: u64 = 1024 * 1024 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApkSetManifest {
    pub path: String,
    pub role: ApkSetEntryRole,
    pub metadata: ApkMetadata,
    pub components: ApkComponentInventory,
    pub sdk_compatibility: ApkSdkAnalysis,
    pub tracker_analysis: TrackerAnalysis,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApkSetIdentityFinding {
    pub field: String,
    pub expected: String,
    pub observed: String,
    pub path: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApkSetAnalysis {
    pub archive_size: u64,
    pub apk_count: usize,
    pub manifests: Vec<ApkSetManifest>,
    pub identity_findings: Vec<ApkSetIdentityFinding>,
    pub limitations: Vec<String>,
}

#[derive(Debug)]
pub enum ApkSetAnalysisError {
    Inventory(ApkSetError),
    Io(String),
    Archive(String),
    ExtractionLimit(String),
    ExtractedSizeMismatch {
        path: String,
        expected: u64,
        actual: u64,
    },
    Tool(String),
}
impl fmt::Display for ApkSetAnalysisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inventory(e) => write!(f, "APK Set inventory failed: {e}"),
            Self::Io(e) => write!(f, "APK Set analysis I/O error: {e}"),
            Self::Archive(e) => write!(f, "APK Set ZIP reader rejected the archive: {e}"),
            Self::ExtractionLimit(p) => write!(f, "extracted APK exceeded the safety limit: {p}"),
            Self::ExtractedSizeMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "extracted size mismatch for {path}: expected {expected}, got {actual}"
            ),
            Self::Tool(e) => write!(f, "APK manifest tool failed: {e}"),
        }
    }
}
impl std::error::Error for ApkSetAnalysisError {}

struct TemporaryApk(PathBuf);
impl Drop for TemporaryApk {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn create_temp_apk() -> Result<(TemporaryApk, File), ApkSetAnalysisError> {
    let directory = std::env::temp_dir();
    for _ in 0..16 {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = directory.join(format!(
            "clean-your-phone-apk-{}-{sequence}.apk",
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options.write(true).read(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((TemporaryApk(path), file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(ApkSetAnalysisError::Io(error.to_string())),
        }
    }
    Err(ApkSetAnalysisError::Io(
        "could not allocate a unique temporary APK path".into(),
    ))
}

/// Extracts and analyzes APK entries one at a time under strict size bounds.
pub async fn analyze_apk_set(
    archive_path: impl AsRef<Path>,
    aapt_executable: Option<&Path>,
) -> Result<ApkSetAnalysis, ApkSetAnalysisError> {
    let archive_path = archive_path.as_ref();
    let inventory = inspect_apk_set(archive_path).map_err(ApkSetAnalysisError::Inventory)?;
    let file = File::open(archive_path).map_err(|e| ApkSetAnalysisError::Io(e.to_string()))?;
    let mut archive =
        zip::ZipArchive::new(file).map_err(|e| ApkSetAnalysisError::Archive(e.to_string()))?;
    let mut manifests = Vec::with_capacity(inventory.apk_count);

    for entry in &inventory.entries {
        if entry.uncompressed_size > MAX_EXTRACTED_APK {
            return Err(ApkSetAnalysisError::ExtractionLimit(entry.path.clone()));
        }
        let mut zip_entry = archive
            .by_name(&entry.path)
            .map_err(|e| ApkSetAnalysisError::Archive(e.to_string()))?;
        let (temporary, mut output) = create_temp_apk()?;
        let mut limited = (&mut zip_entry).take(MAX_EXTRACTED_APK + 1);
        let actual = std::io::copy(&mut limited, &mut output)
            .map_err(|e| ApkSetAnalysisError::Io(e.to_string()))?;
        output
            .flush()
            .map_err(|e| ApkSetAnalysisError::Io(e.to_string()))?;
        if actual > MAX_EXTRACTED_APK {
            return Err(ApkSetAnalysisError::ExtractionLimit(entry.path.clone()));
        }
        if actual != entry.uncompressed_size {
            return Err(ApkSetAnalysisError::ExtractedSizeMismatch {
                path: entry.path.clone(),
                expected: entry.uncompressed_size,
                actual,
            });
        }
        drop(output);
        drop(zip_entry);

        let mut metadata_client = AaptClient::new();
        let mut component_client = AaptComponentClient::new();
        if let Some(executable) = aapt_executable {
            metadata_client = metadata_client.with_executable(executable);
            component_client = component_client.with_executable(executable);
        }
        let metadata = metadata_client
            .inspect(&temporary.0)
            .await
            .map_err(|e| ApkSetAnalysisError::Tool(e.to_string()))?;
        let components = component_client
            .inspect(&temporary.0)
            .await
            .map_err(|e| ApkSetAnalysisError::Tool(e.to_string()))?;
        manifests.push(ApkSetManifest {
            path: entry.path.clone(),
            role: entry.role,
            sdk_compatibility: analyze_sdk_compatibility(&metadata),
            tracker_analysis: analyze_trackers(&metadata, &components),
            metadata,
            components,
        });
        drop(temporary);
    }

    let mut identity_findings = Vec::new();
    let baseline = manifests
        .iter()
        .find(|item| item.role == ApkSetEntryRole::Base)
        .or_else(|| {
            manifests
                .iter()
                .find(|item| item.role == ApkSetEntryRole::Standalone)
        })
        .or_else(|| manifests.first());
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
                        identity_findings.push(ApkSetIdentityFinding {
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

    Ok(ApkSetAnalysis {
        archive_size: inventory.archive_size,
        apk_count: manifests.len(),
        manifests,
        identity_findings,
        limitations: vec![
            "Manifest analysis is static metadata inspection; APK code is never executed.".into(),
            "Package and version mismatches are reported only when both values are present.".into(),
            "This analysis does not prove that the split set is complete or installable.".into(),
            "Temporary extracted APK files are deleted after each entry is inspected.".into(),
            "No Android device, ADB command, network, upload, or telemetry is used.".into(),
        ],
    })
}
