//! Local, read-only APK manifest component inventory using Android SDK Build Tools.
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
    time::timeout,
};

const DEFAULT_OUTPUT_LIMIT: usize = 8 * 1024 * 1024;
const DEFAULT_MAX_APK_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_COMPONENTS: usize = 4096;
const MAX_ATTRIBUTE_VALUE: usize = 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApkComponent {
    pub kind: String,
    pub name: String,
    pub exported: Option<bool>,
    pub enabled: Option<bool>,
    pub permission: Option<String>,
    pub has_intent_filter: bool,
}
/// Explicit application-level manifest security declarations. Missing values remain unknown.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApkApplicationConfig {
    pub debuggable: Option<bool>,
    pub allow_backup: Option<bool>,
    pub uses_cleartext_traffic: Option<bool>,
    pub test_only: Option<bool>,
    pub request_legacy_external_storage: Option<bool>,
    pub network_security_config: Option<String>,
}
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApkComponentInventory {
    pub components: Vec<ApkComponent>,
    pub application: ApkApplicationConfig,
}

#[derive(Debug)]
pub enum ApkComponentError {
    Io(std::io::Error),
    ToolNotFound(String),
    TimedOut,
    OutputLimitExceeded,
    InputTooLarge { actual_bytes: u64, limit_bytes: u64 },
    Failed(String),
    InvalidOutput(String),
}
impl fmt::Display for ApkComponentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "aapt component inspection I/O error: {error}"),
            Self::ToolNotFound(path) => write!(f, "aapt executable not found: {path}"),
            Self::TimedOut => f.write_str("APK component inspection timed out"),
            Self::OutputLimitExceeded => {
                f.write_str("aapt component output exceeded the configured limit")
            }
            Self::InputTooLarge {
                actual_bytes,
                limit_bytes,
            } => write!(
                f,
                "APK input size {actual_bytes} bytes exceeds the {limit_bytes} byte limit"
            ),
            Self::Failed(message) => write!(f, "aapt component inspection failed: {message}"),
            Self::InvalidOutput(message) => write!(f, "invalid aapt XML tree output: {message}"),
        }
    }
}
impl std::error::Error for ApkComponentError {}

/// Parses aapt dump xmltree text. Unknown fields are ignored; omitted values remain unknown.
pub fn parse_component_inventory(input: &str) -> Result<ApkComponentInventory, ApkComponentError> {
    #[derive(Default)]
    struct Pending {
        indent: usize,
        kind: String,
        name: Option<String>,
        exported: Option<bool>,
        enabled: Option<bool>,
        permission: Option<String>,
        has_intent_filter: bool,
    }
    fn finish(
        pending: Option<Pending>,
        output: &mut Vec<ApkComponent>,
    ) -> Result<(), ApkComponentError> {
        if let Some(item) = pending {
            if let Some(name) = item.name {
                if name.is_empty() || name.len() > MAX_ATTRIBUTE_VALUE {
                    return Err(ApkComponentError::InvalidOutput(
                        "component name is empty or exceeds the attribute limit".into(),
                    ));
                }
                if output.len() >= MAX_COMPONENTS {
                    return Err(ApkComponentError::InvalidOutput(
                        "component count exceeds the safety limit".into(),
                    ));
                }
                output.push(ApkComponent {
                    kind: item.kind,
                    name,
                    exported: item.exported,
                    enabled: item.enabled,
                    permission: item.permission,
                    has_intent_filter: item.has_intent_filter,
                });
            }
        }
        Ok(())
    }
    fn attribute_value(line: &str, attribute: &str) -> Option<String> {
        let start = line.find(attribute)? + attribute.len();
        let rest = &line[start..];
        let marker = rest.find("=\"")?;
        let value = &rest[marker + 2..];
        let end = value.find('"')?;
        let value = &value[..end];
        (value.len() <= MAX_ATTRIBUTE_VALUE).then(|| value.to_owned())
    }
    fn raw_attribute_value(line: &str, attribute: &str) -> Option<String> {
        let start = line.find(attribute)? + attribute.len();
        let rest = line[start..].split_once('=')?.1.trim();
        if let Some(typed) = rest.strip_prefix("(type ") {
            let (type_id, value) = typed.split_once(')')?;
            let value = value.split_whitespace().next()?;
            return Some(format!("type {type_id}: {value}"));
        }
        let value = if let Some(quoted) = rest.strip_prefix('"') {
            quoted.split('"').next()?
        } else {
            rest.split_whitespace().next()?
        };
        (!value.is_empty() && value.len() <= MAX_ATTRIBUTE_VALUE).then(|| value.to_owned())
    }
    fn typed_bool(line: &str, attribute: &str) -> Option<bool> {
        let start = line.find(attribute)? + attribute.len();
        let rest = &line[start..];
        let marker = rest.find("=(type 0x12)")?;
        let value = rest[marker + "=(type 0x12)".len()..].trim();
        match value.split_whitespace().next()? {
            "0xffffffff" | "0x00000001" | "0x1" => Some(true),
            "0x00000000" | "0x0" => Some(false),
            _ => None,
        }
    }

    let mut inventory = ApkComponentInventory::default();
    let mut application_indent: Option<usize> = None;
    let mut pending: Option<Pending> = None;
    for line in input.lines() {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if let Some(element) = trimmed.strip_prefix("E: ") {
            let kind = element.split_whitespace().next().unwrap_or_default();
            if kind == "application" {
                application_indent = Some(indent);
            } else if matches!(
                kind,
                "activity" | "activity-alias" | "service" | "receiver" | "provider"
            ) {
                if pending
                    .as_ref()
                    .is_some_and(|current| indent <= current.indent)
                {
                    finish(pending.take(), &mut inventory.components)?;
                }
                if pending.is_none() {
                    pending = Some(Pending {
                        indent,
                        kind: kind.to_owned(),
                        ..Pending::default()
                    });
                } else if pending
                    .as_ref()
                    .is_some_and(|current| indent > current.indent)
                {
                    return Err(ApkComponentError::InvalidOutput(
                        "nested component element encountered".into(),
                    ));
                }
            } else if kind == "intent-filter" {
                if let Some(current) = pending.as_mut() {
                    if indent > current.indent {
                        current.has_intent_filter = true;
                    }
                }
            }
            continue;
        }
        if trimmed.starts_with("A: ") && application_indent.is_some_and(|app| indent == app + 2) {
            let config = &mut inventory.application;
            if trimmed.contains("android:debuggable") {
                config.debuggable = typed_bool(trimmed, "android:debuggable");
            } else if trimmed.contains("android:allowBackup") {
                config.allow_backup = typed_bool(trimmed, "android:allowBackup");
            } else if trimmed.contains("android:usesCleartextTraffic") {
                config.uses_cleartext_traffic = typed_bool(trimmed, "android:usesCleartextTraffic");
            } else if trimmed.contains("android:testOnly") {
                config.test_only = typed_bool(trimmed, "android:testOnly");
            } else if trimmed.contains("android:requestLegacyExternalStorage") {
                config.request_legacy_external_storage =
                    typed_bool(trimmed, "android:requestLegacyExternalStorage");
            } else if trimmed.contains("android:networkSecurityConfig") {
                config.network_security_config =
                    raw_attribute_value(trimmed, "android:networkSecurityConfig");
            }
        }
        let Some(current) = pending.as_mut() else {
            continue;
        };
        if indent <= current.indent || !trimmed.starts_with("A: ") {
            continue;
        }
        if trimmed.contains("android:name") {
            current.name = attribute_value(trimmed, "android:name");
        } else if trimmed.contains("android:exported") {
            current.exported = typed_bool(trimmed, "android:exported");
        } else if trimmed.contains("android:enabled") {
            current.enabled = typed_bool(trimmed, "android:enabled");
        } else if trimmed.contains("android:permission") {
            current.permission = attribute_value(trimmed, "android:permission");
        }
    }
    finish(pending, &mut inventory.components)?;
    Ok(inventory)
}

#[derive(Clone, Debug)]
pub struct AaptComponentClient {
    executable: PathBuf,
    timeout: Duration,
    output_limit: usize,
    max_apk_bytes: u64,
}
impl Default for AaptComponentClient {
    fn default() -> Self {
        Self::new()
    }
}
impl AaptComponentClient {
    pub fn new() -> Self {
        Self {
            executable: PathBuf::from("aapt"),
            timeout: Duration::from_secs(30),
            output_limit: DEFAULT_OUTPUT_LIMIT,
            max_apk_bytes: DEFAULT_MAX_APK_BYTES,
        }
    }
    pub fn with_executable(mut self, path: impl AsRef<Path>) -> Self {
        self.executable = path.as_ref().to_path_buf();
        self
    }
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
    pub fn with_output_limit(mut self, bytes: usize) -> Self {
        self.output_limit = bytes;
        self
    }
    pub fn with_max_apk_bytes(mut self, bytes: u64) -> Self {
        self.max_apk_bytes = bytes;
        self
    }

    pub async fn inspect(
        &self,
        apk_path: impl AsRef<Path>,
    ) -> Result<ApkComponentInventory, ApkComponentError> {
        use std::process::Stdio;
        let path = std::fs::canonicalize(apk_path).map_err(ApkComponentError::Io)?;
        let metadata = std::fs::metadata(&path).map_err(ApkComponentError::Io)?;
        if !metadata.is_file() {
            return Err(ApkComponentError::Failed(
                "input path is not a regular file".into(),
            ));
        }
        if metadata.len() > self.max_apk_bytes {
            return Err(ApkComponentError::InputTooLarge {
                actual_bytes: metadata.len(),
                limit_bytes: self.max_apk_bytes,
            });
        }
        let mut command = Command::new(&self.executable);
        command
            .arg("dump")
            .arg("xmltree")
            .arg(&path)
            .arg("AndroidManifest.xml")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = command.spawn().map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                ApkComponentError::ToolNotFound(self.executable.display().to_string())
            } else {
                ApkComponentError::Io(error)
            }
        })?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| ApkComponentError::Failed("stdout pipe unavailable".into()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| ApkComponentError::Failed("stderr pipe unavailable".into()))?;
        let limit = self.output_limit;
        async fn read_bounded<R: AsyncRead + Unpin>(
            mut reader: R,
            limit: usize,
        ) -> Result<Vec<u8>, ApkComponentError> {
            let mut result = Vec::new();
            let mut buffer = [0_u8; 8192];
            loop {
                let count = reader
                    .read(&mut buffer)
                    .await
                    .map_err(ApkComponentError::Io)?;
                if count == 0 {
                    break;
                }
                if result.len().saturating_add(count) > limit {
                    return Err(ApkComponentError::OutputLimitExceeded);
                }
                result.extend_from_slice(&buffer[..count]);
            }
            Ok(result)
        }
        let execution = async {
            tokio::try_join!(
                async { child.wait().await.map_err(ApkComponentError::Io) },
                read_bounded(stdout, limit),
                read_bounded(stderr, limit)
            )
        };
        let (status, stdout, stderr) = timeout(self.timeout, execution)
            .await
            .map_err(|_| ApkComponentError::TimedOut)??;
        if !status.success() {
            return Err(ApkComponentError::Failed(
                String::from_utf8_lossy(&stderr).trim().to_owned(),
            ));
        }
        let output = String::from_utf8(stdout)
            .map_err(|error| ApkComponentError::InvalidOutput(error.to_string()))?;
        parse_component_inventory(&output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const TREE: &str = concat!(
        "E: manifest (line=2)\n",
        "  E: application (line=8)\n",
        "    A: android:debuggable(0x0101000f)=(type 0x12)0xffffffff\n",
        "    A: android:allowBackup(0x01010280)=(type 0x12)0x00000001\n",
        "    A: android:usesCleartextTraffic(0x010104ec)=(type 0x12)0x00000000\n",
        "    A: android:networkSecurityConfig(0x01010527)=(type 0x01)0x7f120001\n",
        "    E: activity (line=10)\n",
        "      A: android:name(0x01010003)=\"com.example.MainActivity\" (Raw: \"com.example.MainActivity\")\n",
        "      A: android:exported(0x01010010)=(type 0x12)0xffffffff\n",
        "      E: intent-filter (line=11)\n",
        "        E: action (line=12)\n",
        "    E: service (line=20)\n",
        "      A: android:name(0x01010003)=\"com.example.SyncService\"\n",
        "      A: android:permission(0x01010006)=\"com.example.SYNC\"\n",
        "      A: android:enabled(0x0101000e)=(type 0x12)0x00000000\n",
        "    E: receiver (line=30)\n",
        "      A: android:name(0x01010003)=\"com.example.BootReceiver\"\n",
        "      E: intent-filter (line=31)\n",
        "    E: provider (line=40)\n",
        "      A: android:name(0x01010003)=\"com.example.DataProvider\"\n",
        "      A: android:exported(0x01010010)=(type 0x12)0x00000000\n",
    );
    #[test]
    fn parses_component_types_attributes_and_intent_filters() {
        let inventory = parse_component_inventory(TREE).unwrap();
        assert_eq!(inventory.components.len(), 4);
        assert_eq!(inventory.components[0].kind, "activity");
        assert_eq!(inventory.components[0].exported, Some(true));
        assert!(inventory.components[0].has_intent_filter);
        assert_eq!(inventory.components[1].enabled, Some(false));
        assert_eq!(
            inventory.components[1].permission.as_deref(),
            Some("com.example.SYNC")
        );
        assert_eq!(inventory.components[2].exported, None);
        assert!(inventory.components[2].has_intent_filter);
        assert_eq!(inventory.components[3].exported, Some(false));
        assert_eq!(inventory.application.debuggable, Some(true));
        assert_eq!(inventory.application.allow_backup, Some(true));
        assert_eq!(inventory.application.uses_cleartext_traffic, Some(false));
        assert_eq!(
            inventory.application.network_security_config.as_deref(),
            Some("type 0x01: 0x7f120001")
        );
    }
    #[test]
    fn preserves_missing_values_and_ignores_unrelated_elements() {
        let inventory = parse_component_inventory(
            "E: manifest\n  E: application\n    E: meta-data\n      A: android:name=\"meta\"\n",
        );
        assert_eq!(inventory.unwrap(), ApkComponentInventory::default());
    }
    #[test]
    fn preserves_unknown_application_attributes_without_inference() {
        let inventory = parse_component_inventory("E: manifest\n  E: application\n").unwrap();
        assert_eq!(inventory.application, ApkApplicationConfig::default());
    }

    #[test]
    fn rejects_excessive_component_count() {
        let mut input = String::new();
        for index in 0..(MAX_COMPONENTS + 1) {
            input.push_str(&format!(
                "E: activity\n  A: android:name=\"com.example.A{index}\"\n"
            ));
        }
        assert!(parse_component_inventory(&input).is_err());
    }
}
