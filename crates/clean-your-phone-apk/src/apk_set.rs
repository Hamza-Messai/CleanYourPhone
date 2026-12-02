//! Metadata-only inventory of Android APK Set ZIP containers.
//! No archive entries are extracted and no APK code is executed.
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fmt, path::Path};

const MAX_ARCHIVE: u64 = 256 * 1024 * 1024;
const MAX_CENTRAL: usize = 32 * 1024 * 1024;
const MAX_ENTRIES: usize = 4096;
const MAX_APK: u64 = 1024 * 1024 * 1024;
const MAX_TOTAL: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApkSetEntryRole {
    Base,
    Split,
    Standalone,
    Other,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApkSetEntry {
    pub path: String,
    pub role: ApkSetEntryRole,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub compression_method: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApkSetInventory {
    pub archive_size: u64,
    pub apk_count: usize,
    pub total_uncompressed_apk_bytes: u64,
    pub entries: Vec<ApkSetEntry>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApkSetError {
    Io(String),
    WrongExtension,
    ArchiveTooLarge,
    InvalidZip(&'static str),
    Zip64Unsupported,
    MultiDiskUnsupported,
    TooManyEntries,
    CentralDirectoryTooLarge,
    InvalidEntryPath(String),
    DuplicateEntry(String),
    EncryptedEntry(String),
    UnsupportedCompression { path: String, method: u16 },
    EntryTooLarge(String),
    TotalExpandedSizeTooLarge,
    NoApkEntries,
}
impl fmt::Display for ApkSetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(v) => write!(f, "could not read APK Set archive: {v}"),
            Self::WrongExtension => f.write_str("input must use the .apks extension"),
            Self::ArchiveTooLarge => {
                f.write_str("APK Set exceeds the 256 MiB in-memory inspection limit")
            }
            Self::InvalidZip(v) => write!(f, "invalid or unsupported ZIP archive: {v}"),
            Self::Zip64Unsupported => f.write_str("ZIP64 APK Set archives are not supported yet"),
            Self::MultiDiskUnsupported => f.write_str("multi-disk ZIP archives are not supported"),
            Self::TooManyEntries => f.write_str("APK Set contains more than 4096 entries"),
            Self::CentralDirectoryTooLarge => f.write_str("ZIP central directory exceeds 32 MiB"),
            Self::InvalidEntryPath(v) => write!(f, "unsafe archive entry path: {v}"),
            Self::DuplicateEntry(v) => write!(f, "duplicate archive entry: {v}"),
            Self::EncryptedEntry(v) => write!(f, "encrypted APK entry is unsupported: {v}"),
            Self::UnsupportedCompression { path, method } => {
                write!(f, "unsupported ZIP method {method}: {path}")
            }
            Self::EntryTooLarge(v) => write!(f, "APK entry exceeds 1 GiB: {v}"),
            Self::TotalExpandedSizeTooLarge => f.write_str("combined APK entries exceed 4 GiB"),
            Self::NoApkEntries => f.write_str("archive contains no APK entries"),
        }
    }
}
impl std::error::Error for ApkSetError {}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(i..i.checked_add(2)?)?.try_into().ok()?,
    ))
}
fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(i..i.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn entry_path(raw: &[u8]) -> Result<String, ApkSetError> {
    let p =
        std::str::from_utf8(raw).map_err(|_| ApkSetError::InvalidZip("entry path is not UTF-8"))?;
    if p.is_empty()
        || p.starts_with('/')
        || p.starts_with('\\')
        || p.contains('\\')
        || p.contains(':')
        || p.chars().any(char::is_control)
        || p.split('/').any(|part| part == "." || part == "..")
    {
        return Err(ApkSetError::InvalidEntryPath(p.to_owned()));
    }
    Ok(p.to_owned())
}
fn role(path: &str) -> ApkSetEntryRole {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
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

/// Inspects a user-selected .apks archive without extracting or executing entries.
pub fn inspect_apk_set(path: impl AsRef<Path>) -> Result<ApkSetInventory, ApkSetError> {
    let path = path.as_ref();
    if !path
        .extension()
        .and_then(|v| v.to_str())
        .is_some_and(|v| v.eq_ignore_ascii_case("apks"))
    {
        return Err(ApkSetError::WrongExtension);
    }
    let meta = std::fs::metadata(path).map_err(|e| ApkSetError::Io(e.to_string()))?;
    if !meta.is_file() {
        return Err(ApkSetError::InvalidZip("input is not a regular file"));
    }
    if meta.len() > MAX_ARCHIVE {
        return Err(ApkSetError::ArchiveTooLarge);
    }
    let bytes = std::fs::read(path).map_err(|e| ApkSetError::Io(e.to_string()))?;
    parse_apk_set_zip(&bytes)
}

/// Parses ZIP end/central-directory metadata only; payload bytes are never decompressed.
pub fn parse_apk_set_zip(bytes: &[u8]) -> Result<ApkSetInventory, ApkSetError> {
    const EOCD: usize = 22;
    if bytes.len() < EOCD {
        return Err(ApkSetError::InvalidZip("file shorter than end record"));
    }
    let start = bytes.len().saturating_sub(EOCD + 65_535);
    let end = (start..=bytes.len() - EOCD)
        .rev()
        .find(|&i| u32_at(bytes, i) == Some(0x0605_4b50))
        .ok_or(ApkSetError::InvalidZip("end record not found"))?;
    let disk = u16_at(bytes, end + 4).ok_or(ApkSetError::InvalidZip("truncated end record"))?;
    let cd_disk = u16_at(bytes, end + 6).ok_or(ApkSetError::InvalidZip("truncated end record"))?;
    let disk_count =
        u16_at(bytes, end + 8).ok_or(ApkSetError::InvalidZip("truncated end record"))?;
    let count = u16_at(bytes, end + 10).ok_or(ApkSetError::InvalidZip("truncated end record"))?;
    let cd_size =
        u32_at(bytes, end + 12).ok_or(ApkSetError::InvalidZip("truncated end record"))? as usize;
    let cd_offset =
        u32_at(bytes, end + 16).ok_or(ApkSetError::InvalidZip("truncated end record"))? as usize;
    let comment =
        u16_at(bytes, end + 20).ok_or(ApkSetError::InvalidZip("truncated end record"))? as usize;
    if end + EOCD + comment != bytes.len() {
        return Err(ApkSetError::InvalidZip("invalid comment length"));
    }
    if disk != 0 || cd_disk != 0 || disk_count != count {
        return Err(ApkSetError::MultiDiskUnsupported);
    }
    if count == u16::MAX || cd_size == u32::MAX as usize || cd_offset == u32::MAX as usize {
        return Err(ApkSetError::Zip64Unsupported);
    }
    if count as usize > MAX_ENTRIES {
        return Err(ApkSetError::TooManyEntries);
    }
    if cd_size > MAX_CENTRAL {
        return Err(ApkSetError::CentralDirectoryTooLarge);
    }
    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or(ApkSetError::InvalidZip("directory bounds overflow"))?;
    if cd_end != end || cd_end > bytes.len() {
        return Err(ApkSetError::InvalidZip("central directory bounds mismatch"));
    }

    let mut cursor = cd_offset;
    let mut seen = BTreeSet::new();
    let mut entries = Vec::new();
    let mut total = 0_u64;
    for _ in 0..count {
        let header_end = cursor
            .checked_add(46)
            .ok_or(ApkSetError::InvalidZip("header overflow"))?;
        let h = bytes
            .get(cursor..header_end)
            .ok_or(ApkSetError::InvalidZip("truncated central header"))?;
        if u32_at(h, 0) != Some(0x0201_4b50) {
            return Err(ApkSetError::InvalidZip("bad central header signature"));
        }
        let host = u16_at(h, 4).unwrap_or_default() >> 8;
        let flags = u16_at(h, 8).unwrap_or_default();
        let method = u16_at(h, 10).unwrap_or_default();
        let compressed = u32_at(h, 20).unwrap_or_default() as u64;
        let uncompressed = u32_at(h, 24).unwrap_or_default() as u64;
        let name_len = u16_at(h, 28).unwrap_or_default() as usize;
        let extra_len = u16_at(h, 30).unwrap_or_default() as usize;
        let comment_len = u16_at(h, 32).unwrap_or_default() as usize;
        let start_disk = u16_at(h, 34).unwrap_or_default();
        let attrs = u32_at(h, 38).unwrap_or_default();
        let local_offset = u32_at(h, 42).unwrap_or_default() as usize;
        let variable_end = header_end
            .checked_add(name_len)
            .and_then(|v| v.checked_add(extra_len))
            .and_then(|v| v.checked_add(comment_len))
            .ok_or(ApkSetError::InvalidZip("entry bounds overflow"))?;
        let variable = bytes
            .get(header_end..variable_end)
            .ok_or(ApkSetError::InvalidZip("truncated central entry"))?;
        let name = entry_path(&variable[..name_len])?;
        cursor = variable_end;
        if start_disk != 0 {
            return Err(ApkSetError::MultiDiskUnsupported);
        }
        if !seen.insert(name.clone()) {
            return Err(ApkSetError::DuplicateEntry(name));
        }
        if !name.to_ascii_lowercase().ends_with(".apk") {
            continue;
        }
        if compressed == u32::MAX as u64
            || uncompressed == u32::MAX as u64
            || local_offset == u32::MAX as usize
        {
            return Err(ApkSetError::Zip64Unsupported);
        }
        if flags & 1 != 0 {
            return Err(ApkSetError::EncryptedEntry(name));
        }
        if method != 0 && method != 8 {
            return Err(ApkSetError::UnsupportedCompression { path: name, method });
        }
        if uncompressed > MAX_APK {
            return Err(ApkSetError::EntryTooLarge(name));
        }
        let local_header_end = local_offset
            .checked_add(30)
            .ok_or(ApkSetError::InvalidZip("local header overflow"))?;
        let local_header = bytes
            .get(local_offset..local_header_end)
            .ok_or(ApkSetError::InvalidZip("local header outside archive"))?;
        if u32_at(local_header, 0) != Some(0x0403_4b50) {
            return Err(ApkSetError::InvalidZip(
                "invalid local file header signature",
            ));
        }
        let local_name_len = u16_at(local_header, 26).unwrap_or_default() as usize;
        let local_extra_len = u16_at(local_header, 28).unwrap_or_default() as usize;
        let local_name_end = local_header_end
            .checked_add(local_name_len)
            .ok_or(ApkSetError::InvalidZip("local name bounds overflow"))?;
        let local_variable_end = local_name_end
            .checked_add(local_extra_len)
            .ok_or(ApkSetError::InvalidZip("local extra bounds overflow"))?;
        let local_name = bytes
            .get(local_header_end..local_name_end)
            .ok_or(ApkSetError::InvalidZip("truncated local entry name"))?;
        if local_name != name.as_bytes() {
            return Err(ApkSetError::InvalidZip(
                "local and central entry names differ",
            ));
        }
        let data_end = local_variable_end
            .checked_add(compressed as usize)
            .ok_or(ApkSetError::InvalidZip("entry data bounds overflow"))?;
        if data_end > cd_offset {
            return Err(ApkSetError::InvalidZip(
                "APK payload overlaps the central directory",
            ));
        }
        total = total
            .checked_add(uncompressed)
            .ok_or(ApkSetError::TotalExpandedSizeTooLarge)?;
        if total > MAX_TOTAL {
            return Err(ApkSetError::TotalExpandedSizeTooLarge);
        }
        let file_type = ((attrs >> 16) as u16) & 0o170000;
        if host == 3 && file_type != 0 && file_type != 0o100000 {
            return Err(ApkSetError::InvalidEntryPath(name));
        }
        entries.push(ApkSetEntry {
            role: role(&name),
            path: name,
            compressed_size: compressed,
            uncompressed_size: uncompressed,
            compression_method: method,
        });
    }
    if cursor != cd_end {
        return Err(ApkSetError::InvalidZip("central directory size mismatch"));
    }
    if entries.is_empty() {
        return Err(ApkSetError::NoApkEntries);
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(ApkSetInventory {
        archive_size: bytes.len() as u64,
        apk_count: entries.len(),
        total_uncompressed_apk_bytes: total,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn zip(names: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for name in names {
            let n = name.as_bytes();
            let offset = out.len() as u32;
            out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
            out.extend_from_slice(&20_u16.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(&[0; 4]);
            out.extend_from_slice(&0_u32.to_le_bytes());
            out.extend_from_slice(&0_u32.to_le_bytes());
            out.extend_from_slice(&0_u32.to_le_bytes());
            out.extend_from_slice(&(n.len() as u16).to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(n);
            cd.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
            cd.extend_from_slice(&((3_u16 << 8) | 20).to_le_bytes());
            cd.extend_from_slice(&20_u16.to_le_bytes());
            cd.extend_from_slice(&0_u16.to_le_bytes());
            cd.extend_from_slice(&0_u16.to_le_bytes());
            cd.extend_from_slice(&[0; 4]);
            cd.extend_from_slice(&0_u32.to_le_bytes()); // CRC-32
            cd.extend_from_slice(&0_u32.to_le_bytes()); // compressed size
            cd.extend_from_slice(&0_u32.to_le_bytes()); // uncompressed size
            cd.extend_from_slice(&(n.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0_u16.to_le_bytes());
            cd.extend_from_slice(&0_u16.to_le_bytes());
            cd.extend_from_slice(&0_u16.to_le_bytes());
            cd.extend_from_slice(&0_u16.to_le_bytes());
            cd.extend_from_slice(&0_u32.to_le_bytes());
            cd.extend_from_slice(&offset.to_le_bytes());
            cd.extend_from_slice(n);
        }
        let off = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&(names.len() as u16).to_le_bytes());
        out.extend_from_slice(&(names.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out
    }
    #[test]
    fn groups_base_and_configuration_splits() {
        let v = parse_apk_set_zip(&zip(&[
            "toc.pb",
            "splits/base-master.apk",
            "splits/split_config.arm64_v8a.apk",
            "splits/split_config.en.apk",
        ]))
        .unwrap();
        assert_eq!(v.apk_count, 3);
        assert_eq!(
            v.entries
                .iter()
                .filter(|e| e.role == ApkSetEntryRole::Base)
                .count(),
            1
        );
        assert_eq!(
            v.entries
                .iter()
                .filter(|e| e.role == ApkSetEntryRole::Split)
                .count(),
            2
        );
    }
    #[test]
    fn rejects_traversal_and_duplicate_paths() {
        assert!(matches!(
            parse_apk_set_zip(&zip(&["../outside.apk"])),
            Err(ApkSetError::InvalidEntryPath(_))
        ));
        assert!(matches!(
            parse_apk_set_zip(&zip(&["splits/base.apk", "splits/base.apk"])),
            Err(ApkSetError::DuplicateEntry(_))
        ));
    }
    #[test]
    fn rejects_apk_entries_with_invalid_local_header() {
        let mut bytes = zip(&["splits/base.apk"]);
        let local_signature = bytes
            .windows(4)
            .position(|v| v == [0x50, 0x4b, 0x03, 0x04])
            .unwrap();
        bytes[local_signature] = 0;
        assert!(matches!(
            parse_apk_set_zip(&bytes),
            Err(ApkSetError::InvalidZip(_))
        ));
    }
    #[test]
    fn rejects_archives_without_apk_entries() {
        assert_eq!(
            parse_apk_set_zip(&zip(&["toc.pb"])),
            Err(ApkSetError::NoApkEntries)
        );
    }
    #[test]
    fn rejects_non_zip_and_truncated_inputs() {
        assert!(matches!(
            parse_apk_set_zip(b"not zip"),
            Err(ApkSetError::InvalidZip(_))
        ));
    }
}
