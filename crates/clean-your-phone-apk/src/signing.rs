//! Local APK signing-certificate verification using Android SDK Build Tools.
//!
//! This module invokes the local apksigner executable only. It never contacts ADB
//! or an Android device and never executes APK application code.
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
    time::timeout,
};

const DEFAULT_OUTPUT_LIMIT: usize = 1024 * 1024;
const DEFAULT_MAX_APK_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApkSignatureReport {
    /// True only after apksigner exits successfully and its output is parsed.
    pub verified: bool,
    pub signer_count: usize,
    pub schemes: Vec<ApkSignatureScheme>,
    pub signers: Vec<ApkSignerCertificate>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApkSignatureScheme {
    pub name: String,
    pub verified: bool,
}
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApkSignerCertificate {
    pub signer_index: usize,
    pub distinguished_name: Option<String>,
    pub sha256_digest: Option<String>,
    pub sha1_digest: Option<String>,
    pub md5_digest: Option<String>,
}
#[derive(Debug)]
pub enum ApkSignerError {
    Io(std::io::Error),
    ToolNotFound(String),
    TimedOut,
    OutputLimitExceeded,
    InputTooLarge { actual_bytes: u64, limit_bytes: u64 },
    Failed(String),
    InvalidOutput(String),
}
impl fmt::Display for ApkSignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "apksigner I/O error: {error}"),
            Self::ToolNotFound(path) => write!(f, "apksigner executable not found: {path}"),
            Self::TimedOut => f.write_str("APK signature verification timed out"),
            Self::OutputLimitExceeded => {
                f.write_str("apksigner output exceeded the configured limit")
            }
            Self::InputTooLarge {
                actual_bytes,
                limit_bytes,
            } => write!(
                f,
                "APK input size {actual_bytes} bytes exceeds the {limit_bytes} byte limit",
                actual_bytes = actual_bytes,
                limit_bytes = limit_bytes
            ),
            Self::Failed(message) => write!(f, "apksigner verification failed: {message}"),
            Self::InvalidOutput(message) => write!(f, "invalid apksigner output: {message}"),
        }
    }
}
impl std::error::Error for ApkSignerError {}

/// Parses textual output from apksigner. The caller must check process exit status separately.
pub fn parse_apksigner_output(input: &str) -> Result<ApkSignatureReport, ApkSignerError> {
    let mut report = ApkSignatureReport::default();
    let mut signers: BTreeMap<usize, ApkSignerCertificate> = BTreeMap::new();
    for line in input.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if let Some(value) = line.strip_prefix("Number of signers:") {
            report.signer_count = value.trim().parse().map_err(|_| {
                ApkSignerError::InvalidOutput("signer count is not an integer".into())
            })?;
            continue;
        }
        if let Some(value) = line.strip_prefix("Verified using ") {
            if let Some((scheme, state)) = value.rsplit_once(':') {
                let state = state.trim();
                if state == "true" || state == "false" {
                    report.schemes.push(ApkSignatureScheme {
                        name: scheme.trim().into(),
                        verified: state == "true",
                    });
                }
            }
            continue;
        }
        let Some(rest) = line.strip_prefix("Signer #") else {
            continue;
        };
        let Some((index_text, field)) = rest.split_once(' ') else {
            continue;
        };
        let index = index_text
            .trim_end_matches(':')
            .parse::<usize>()
            .ok()
            .filter(|index| *index > 0)
            .ok_or_else(|| ApkSignerError::InvalidOutput("invalid signer index".into()))?;
        let Some((label, value)) = field.split_once(':') else {
            continue;
        };
        let signer = signers
            .entry(index)
            .or_insert_with(|| ApkSignerCertificate {
                signer_index: index,
                ..Default::default()
            });
        let value = value.trim().to_owned();
        match label.trim() {
            "certificate DN" => signer.distinguished_name = Some(value),
            "certificate SHA-256 digest" => signer.sha256_digest = Some(value.to_ascii_lowercase()),
            "certificate SHA-1 digest" => signer.sha1_digest = Some(value.to_ascii_lowercase()),
            "certificate MD5 digest" => signer.md5_digest = Some(value.to_ascii_lowercase()),
            _ => {}
        }
    }
    report.signers = signers.into_values().collect();
    if report.signer_count == 0 || report.signers.is_empty() {
        return Err(ApkSignerError::InvalidOutput(
            "no signer certificate information was reported".into(),
        ));
    }
    if report.signer_count != report.signers.len() {
        return Err(ApkSignerError::InvalidOutput(
            "reported signer count does not match parsed signer records".into(),
        ));
    }
    for signer in &report.signers {
        if let Some(digest) = &signer.sha256_digest {
            let compact: String = digest
                .chars()
                .filter(|character| *character != ':')
                .collect();
            if compact.len() != 64 || !compact.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(ApkSignerError::InvalidOutput(
                    "signer SHA-256 certificate digest is malformed".into(),
                ));
            }
        }
    }
    Ok(report)
}

#[derive(Clone, Debug)]
pub struct ApkSignerClient {
    executable: PathBuf,
    timeout: Duration,
    output_limit: usize,
    max_apk_bytes: u64,
}
impl Default for ApkSignerClient {
    fn default() -> Self {
        Self::new()
    }
}
impl ApkSignerClient {
    pub fn new() -> Self {
        Self {
            executable: PathBuf::from("apksigner"),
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

    pub async fn verify(
        &self,
        apk_path: impl AsRef<Path>,
    ) -> Result<ApkSignatureReport, ApkSignerError> {
        use std::process::Stdio;
        let path = std::fs::canonicalize(apk_path).map_err(ApkSignerError::Io)?;
        let metadata = std::fs::metadata(&path).map_err(ApkSignerError::Io)?;
        if !metadata.is_file() {
            return Err(ApkSignerError::Failed(
                "input path is not a regular file".into(),
            ));
        }
        if metadata.len() > self.max_apk_bytes {
            return Err(ApkSignerError::InputTooLarge {
                actual_bytes: metadata.len(),
                limit_bytes: self.max_apk_bytes,
            });
        }
        let mut command = Command::new(&self.executable);
        command
            .arg("verify")
            .arg("--verbose")
            .arg("--print-certs")
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = command.spawn().map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                ApkSignerError::ToolNotFound(self.executable.display().to_string())
            } else {
                ApkSignerError::Io(error)
            }
        })?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| ApkSignerError::Failed("stdout pipe unavailable".into()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| ApkSignerError::Failed("stderr pipe unavailable".into()))?;
        let limit = self.output_limit;
        async fn read_bounded<R: AsyncRead + Unpin>(
            mut reader: R,
            limit: usize,
        ) -> Result<Vec<u8>, ApkSignerError> {
            let mut result = Vec::new();
            let mut buffer = [0_u8; 8192];
            loop {
                let count = reader.read(&mut buffer).await.map_err(ApkSignerError::Io)?;
                if count == 0 {
                    break;
                }
                if result.len().saturating_add(count) > limit {
                    return Err(ApkSignerError::OutputLimitExceeded);
                }
                result.extend_from_slice(&buffer[..count]);
            }
            Ok(result)
        }
        let execution = async {
            tokio::try_join!(
                async { child.wait().await.map_err(ApkSignerError::Io) },
                read_bounded(stdout, limit),
                read_bounded(stderr, limit)
            )
        };
        let (status, stdout, stderr) = timeout(self.timeout, execution)
            .await
            .map_err(|_| ApkSignerError::TimedOut)??;
        if !status.success() {
            let message = String::from_utf8_lossy(&stderr).trim().to_owned();
            return Err(ApkSignerError::Failed(if message.is_empty() {
                String::from_utf8_lossy(&stdout).trim().into()
            } else {
                message
            }));
        }
        let stdout = String::from_utf8(stdout)
            .map_err(|error| ApkSignerError::InvalidOutput(error.to_string()))?;
        let stderr = String::from_utf8_lossy(&stderr);
        let mut report = parse_apksigner_output(&format!("{stdout}\n{stderr}"))?;
        report.verified = true;
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const VALID: &str = concat!(
        "Verifies\n",
        "Verified using v1 scheme (JAR signing): true\n",
        "Verified using v2 scheme (APK Signature Scheme v2): true\n",
        "Number of signers: 1\n",
        "Signer #1 certificate DN: CN=Example, O=Vendor\n",
        "Signer #1 certificate SHA-256 digest: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
        "Signer #1 certificate SHA-1 digest: 0123456789abcdef0123456789abcdef01234567\n",
        "Signer #1 certificate MD5 digest: 0123456789abcdef0123456789abcdef\n",
    );
    #[test]
    fn parses_signer_identity_and_verified_schemes() {
        let report = parse_apksigner_output(VALID).unwrap();
        assert_eq!(report.signer_count, 1);
        assert_eq!(
            report.signers[0].distinguished_name.as_deref(),
            Some("CN=Example, O=Vendor")
        );
        assert_eq!(report.schemes.len(), 2);
        assert!(report.schemes.iter().all(|scheme| scheme.verified));
        assert!(
            !report.verified,
            "parsing output alone must not assert process verification"
        );
    }
    #[test]
    fn rejects_missing_signers_and_inconsistent_signer_counts() {
        assert!(parse_apksigner_output("Verifies\n").is_err());
        assert!(
            parse_apksigner_output("Number of signers: 2\nSigner #1 certificate DN: CN=One\n")
                .is_err()
        );
    }
    #[test]
    fn rejects_malformed_sha256_digest() {
        assert!(
            parse_apksigner_output(&VALID.replace(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "not-a-digest"
            ))
            .is_err()
        );
    }
    #[test]
    fn retains_explicit_failed_scheme_state() {
        let input = VALID.replace(
            "APK Signature Scheme v2): true",
            "APK Signature Scheme v2): false",
        );
        let report = parse_apksigner_output(&input).unwrap();
        assert!(report.schemes.iter().any(|scheme| !scheme.verified));
    }
}
