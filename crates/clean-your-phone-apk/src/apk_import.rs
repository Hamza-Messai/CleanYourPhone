//! Unified, bounded inventory for local APK, APK Set, and split-directory inputs.
//! This module discovers paths and metadata only; it never extracts or executes APK code.

use crate::{ApkSetEntryRole, ApkSetError, inspect_apk_set};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    path::{Path, PathBuf},
};

const MAX_APK_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_TOTAL_APK_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_APK_FILES: usize = 4096;
const MAX_VISITED_ENTRIES: usize = 16_384;
const MAX_DIRECTORY_DEPTH: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApkInputKind {
    SingleApk,
    ApkSetArchive,
    SplitDirectory,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApkInputEntry {
    /// Path relative to the selected directory, archive member name, or selected APK path.
    pub path: String,
    pub role: ApkSetEntryRole,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApkInputInventory {
    pub kind: ApkInputKind,
    pub source: String,
    pub apk_count: usize,
    pub total_apk_bytes: u64,
    pub entries: Vec<ApkInputEntry>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApkInputError {
    Io(String),
    UnsupportedInput,
    SymbolicLink(String),
    DirectoryTooDeep,
    TooManyEntries,
    TooManyApks,
    ApkTooLarge(String),
    TotalSizeTooLarge,
    EmptyInput,
    ApkSet(String),
}
impl fmt::Display for ApkInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(message) => write!(f, "local APK input I/O error: {message}"),
            Self::UnsupportedInput => {
                f.write_str("input must be an .apk file, .apks archive, or directory")
            }
            Self::SymbolicLink(path) => write!(
                f,
                "symbolic links are not accepted in APK import inputs: {path}"
            ),
            Self::DirectoryTooDeep => {
                f.write_str("split directory exceeds the maximum traversal depth")
            }
            Self::TooManyEntries => {
                f.write_str("split directory contains too many filesystem entries")
            }
            Self::TooManyApks => f.write_str("input contains more than 4096 APK files"),
            Self::ApkTooLarge(path) => write!(f, "APK exceeds the 1 GiB per-file limit: {path}"),
            Self::TotalSizeTooLarge => {
                f.write_str("combined APK files exceed the 4 GiB total limit")
            }
            Self::EmptyInput => f.write_str("input contains no APK files"),
            Self::ApkSet(message) => write!(f, "APK Set inventory failed: {message}"),
        }
    }
}
impl std::error::Error for ApkInputError {}

fn apk_role(path: &str) -> ApkSetEntryRole {
    let name = path
        .rsplit(|character| character == '/' || character == '\\')
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase();
    if name == "base.apk" || name == "base-master.apk" {
        ApkSetEntryRole::Base
    } else if name.starts_with("split_config_")
        || name.starts_with("split_")
        || name.ends_with("-config.apk")
    {
        ApkSetEntryRole::Split
    } else if name == "standalone.apk" {
        ApkSetEntryRole::Standalone
    } else {
        ApkSetEntryRole::Other
    }
}

fn is_apk(path: &Path) -> bool {
    path.extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| value.eq_ignore_ascii_case("apk"))
}

fn push_entry(
    entries: &mut Vec<ApkInputEntry>,
    total: &mut u64,
    path: String,
    size: u64,
) -> Result<(), ApkInputError> {
    if size > MAX_APK_BYTES {
        return Err(ApkInputError::ApkTooLarge(path));
    }
    if entries.len() >= MAX_APK_FILES {
        return Err(ApkInputError::TooManyApks);
    }
    *total = total
        .checked_add(size)
        .ok_or(ApkInputError::TotalSizeTooLarge)?;
    if *total > MAX_TOTAL_APK_BYTES {
        return Err(ApkInputError::TotalSizeTooLarge);
    }
    entries.push(ApkInputEntry {
        role: apk_role(&path),
        path,
        size_bytes: size,
    });
    Ok(())
}

struct DirectoryWalker {
    root: PathBuf,
    entries: Vec<ApkInputEntry>,
    total: u64,
    visited: usize,
}
impl DirectoryWalker {
    fn visit(&mut self, directory: &Path, depth: usize) -> Result<(), ApkInputError> {
        if depth > MAX_DIRECTORY_DEPTH {
            return Err(ApkInputError::DirectoryTooDeep);
        }
        let mut children = Vec::new();
        for entry in
            std::fs::read_dir(directory).map_err(|error| ApkInputError::Io(error.to_string()))?
        {
            self.visited += 1;
            if self.visited > MAX_VISITED_ENTRIES {
                return Err(ApkInputError::TooManyEntries);
            }
            let entry = entry.map_err(|error| ApkInputError::Io(error.to_string()))?;
            children.push(entry.path());
        }
        children.sort();

        for child in children {
            let metadata = std::fs::symlink_metadata(&child)
                .map_err(|error| ApkInputError::Io(error.to_string()))?;
            if metadata.file_type().is_symlink() {
                return Err(ApkInputError::SymbolicLink(child.display().to_string()));
            }
            if metadata.is_dir() {
                self.visit(&child, depth + 1)?;
            } else if metadata.is_file() && is_apk(&child) {
                let canonical = std::fs::canonicalize(&child)
                    .map_err(|error| ApkInputError::Io(error.to_string()))?;
                if !canonical.starts_with(&self.root) {
                    return Err(ApkInputError::SymbolicLink(child.display().to_string()));
                }
                let relative = child
                    .strip_prefix(&self.root)
                    .map_err(|error| ApkInputError::Io(error.to_string()))?;
                push_entry(
                    &mut self.entries,
                    &mut self.total,
                    relative.to_string_lossy().replace('\\', "/"),
                    metadata.len(),
                )?;
            }
        }
        Ok(())
    }
}

/// Discovers a user-selected APK input without extracting archives or following symlinks.
pub fn inspect_apk_input(path: impl AsRef<Path>) -> Result<ApkInputInventory, ApkInputError> {
    let path = path.as_ref();
    let metadata =
        std::fs::symlink_metadata(path).map_err(|error| ApkInputError::Io(error.to_string()))?;
    if metadata.file_type().is_symlink() {
        return Err(ApkInputError::SymbolicLink(path.display().to_string()));
    }

    if metadata.is_file() && is_apk(path) {
        let canonical =
            std::fs::canonicalize(path).map_err(|error| ApkInputError::Io(error.to_string()))?;
        let mut entries = Vec::new();
        let mut total = 0;
        push_entry(
            &mut entries,
            &mut total,
            canonical.display().to_string(),
            metadata.len(),
        )?;
        return Ok(ApkInputInventory {
            kind: ApkInputKind::SingleApk,
            source: canonical.display().to_string(),
            apk_count: 1,
            total_apk_bytes: total,
            entries,
            limitations: vec![
                "Only the selected APK file was inventoried; no manifest was parsed.".into(),
                "APK code was not executed and no device or network was accessed.".into(),
            ],
        });
    }

    if metadata.is_file()
        && path
            .extension()
            .and_then(|value| value.to_str())
            .is_some_and(|value| value.eq_ignore_ascii_case("apks"))
    {
        let inventory = inspect_apk_set(path)
            .map_err(|error: ApkSetError| ApkInputError::ApkSet(error.to_string()))?;
        let entries = inventory
            .entries
            .into_iter()
            .map(|entry| ApkInputEntry {
                path: entry.path,
                role: entry.role,
                size_bytes: entry.uncompressed_size,
            })
            .collect();
        return Ok(ApkInputInventory {
            kind: ApkInputKind::ApkSetArchive,
            source: std::fs::canonicalize(path)
                .unwrap_or_else(|_| path.to_path_buf())
                .display()
                .to_string(),
            apk_count: inventory.apk_count,
            total_apk_bytes: inventory.total_uncompressed_apk_bytes,
            entries,
            limitations: vec![
                "APK Set ZIP entries were inventoried only; no archive entry was extracted.".into(),
                "This inventory does not prove split completeness or installability.".into(),
                "APK code was not executed and no device or network was accessed.".into(),
            ],
        });
    }

    if metadata.is_dir() {
        let root =
            std::fs::canonicalize(path).map_err(|error| ApkInputError::Io(error.to_string()))?;
        let mut walker = DirectoryWalker {
            root: root.clone(),
            entries: Vec::new(),
            total: 0,
            visited: 0,
        };
        walker.visit(&root, 0)?;
        if walker.entries.is_empty() {
            return Err(ApkInputError::EmptyInput);
        }
        walker
            .entries
            .sort_by(|left, right| left.path.cmp(&right.path));
        return Ok(ApkInputInventory {
            kind: ApkInputKind::SplitDirectory,
            source: root.display().to_string(),
            apk_count: walker.entries.len(),
            total_apk_bytes: walker.total,
            entries: walker.entries,
            limitations: vec![
                "Directory discovery is recursive and limited to 16 levels and 16384 visited entries.".into(),
                "Symbolic links are rejected; only regular .apk files are included.".into(),
                "Files were inventoried only; no manifest was parsed or file copied.".into(),
                "APK code was not executed and no device or network was accessed.".into(),
            ],
        });
    }

    Err(ApkInputError::UnsupportedInput)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory(PathBuf);
    impl TestDirectory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "clean-your-phone-import-test-{}-{}",
                std::process::id(),
                NEXT_DIR.fetch_add(1, Ordering::Relaxed),
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn inventories_a_single_apk_file() {
        let directory = TestDirectory::new();
        let apk = directory.path().join("sample.apk");
        std::fs::write(&apk, b"apk bytes").unwrap();
        let inventory = inspect_apk_input(&apk).unwrap();
        assert_eq!(inventory.kind, ApkInputKind::SingleApk);
        assert_eq!(inventory.apk_count, 1);
        assert_eq!(inventory.total_apk_bytes, 9);
    }

    #[test]
    fn recursively_inventories_split_apks_in_stable_order() {
        let directory = TestDirectory::new();
        let splits = directory.path().join("splits");
        std::fs::create_dir(&splits).unwrap();
        std::fs::write(splits.join("split_config.en.apk"), b"language").unwrap();
        std::fs::write(directory.path().join("base.apk"), b"base").unwrap();
        std::fs::write(directory.path().join("notes.txt"), b"ignored").unwrap();
        let inventory = inspect_apk_input(directory.path()).unwrap();
        assert_eq!(inventory.kind, ApkInputKind::SplitDirectory);
        assert_eq!(inventory.apk_count, 2);
        assert_eq!(inventory.entries[0].role, ApkSetEntryRole::Base);
        assert_eq!(inventory.entries[1].role, ApkSetEntryRole::Split);
        assert!(inventory.entries[0].path < inventory.entries[1].path);
    }

    #[test]
    fn rejects_empty_directory_and_oversized_apk() {
        let directory = TestDirectory::new();
        assert_eq!(
            inspect_apk_input(directory.path()),
            Err(ApkInputError::EmptyInput)
        );
        let apk = directory.path().join("too-large.apk");
        let file = std::fs::File::create(&apk).unwrap();
        file.set_len(MAX_APK_BYTES + 1).unwrap();
        assert!(matches!(
            inspect_apk_input(apk),
            Err(ApkInputError::ApkTooLarge(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symbolic_links_in_split_directories() {
        use std::os::unix::fs::symlink;
        let directory = TestDirectory::new();
        let target = directory.path().join("target.apk");
        std::fs::write(&target, b"apk").unwrap();
        symlink(&target, directory.path().join("linked.apk")).unwrap();
        assert!(matches!(
            inspect_apk_input(directory.path()),
            Err(ApkInputError::SymbolicLink(_))
        ));
    }
}
