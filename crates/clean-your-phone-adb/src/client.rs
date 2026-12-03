use serde::Serialize;
use std::{
    collections::BTreeSet,
    ffi::OsString,
    path::{Path, PathBuf},
    process::Stdio,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use clean_your_phone_apk::{AaptClient, ApkSignerClient};
use clean_your_phone_core::{
    AndroidAppOp, AndroidDevice, AndroidDeviceInfo, AndroidPackage, AndroidPackageIdentity,
    AndroidPermission, CleanYourPhoneError, DeviceBackend, DeviceId, PackageName,
};
use tokio::{
    fs::{self, OpenOptions},
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::Command,
    time::timeout,
};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_OUTPUT_LIMIT: usize = 8 * 1024 * 1024;
const MAX_DEVICE_APK_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_DEVICE_APK_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_DEVICE_APK_COUNT: usize = 256;
const APK_TRANSFER_TIMEOUT: Duration = Duration::from_secs(180);

/// One APK copied from a selected device to the host; the source device is never modified.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExtractedApkFile {
    pub remote_path: String,
    pub local_path: PathBuf,
    pub size_bytes: u64,
}

/// Host-side result for a read-only package APK extraction.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PackageApkExtraction {
    pub package_name: String,
    pub destination: PathBuf,
    pub files: Vec<ExtractedApkFile>,
    pub total_bytes: u64,
    pub device_modified: bool,
}

/// Executes a narrowly allow-listed set of read-only ADB commands.
#[derive(Clone, Debug)]
pub struct AdbClient {
    executable: PathBuf,
    command_timeout: Duration,
    output_limit_bytes: usize,
    apk_signer: ApkSignerClient,
    apk_metadata: AaptClient,
}

impl Default for AdbClient {
    fn default() -> Self {
        Self::new()
    }
}

impl AdbClient {
    /// Uses the ADB executable resolved from the host PATH.
    pub fn new() -> Self {
        Self {
            executable: PathBuf::from("adb"),
            command_timeout: DEFAULT_TIMEOUT,
            output_limit_bytes: DEFAULT_OUTPUT_LIMIT,
            apk_signer: ApkSignerClient::new(),
            apk_metadata: AaptClient::new(),
        }
    }

    /// Uses an explicitly configured ADB executable path.
    pub fn with_executable(mut self, executable: impl AsRef<Path>) -> Self {
        self.executable = executable.as_ref().to_path_buf();
        self
    }

    /// Sets the maximum duration for each ADB process invocation.
    pub fn with_timeout(mut self, command_timeout: Duration) -> Self {
        self.command_timeout = command_timeout;
        self
    }

    /// Sets the maximum number of bytes accepted from each output stream.
    pub fn with_output_limit(mut self, output_limit_bytes: usize) -> Self {
        self.output_limit_bytes = output_limit_bytes;
        self
    }

    /// Uses an explicitly configured local Android SDK `apksigner` executable.
    pub fn with_apksigner_executable(mut self, executable: impl AsRef<Path>) -> Self {
        self.apk_signer = ApkSignerClient::new().with_executable(executable);
        self
    }

    /// Uses an explicitly configured local Android SDK `aapt` executable.
    pub fn with_aapt_executable(mut self, executable: impl AsRef<Path>) -> Self {
        self.apk_metadata = AaptClient::new().with_executable(executable);
        self
    }

    /// Checks the host-side ADB installation. This does not contact an Android device.
    pub async fn version(&self) -> Result<String, CleanYourPhoneError> {
        self.run([OsString::from("version")]).await
    }

    async fn run<I>(&self, args: I) -> Result<String, CleanYourPhoneError>
    where
        I: IntoIterator<Item = OsString>,
    {
        let mut command = Command::new(&self.executable);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = command.spawn().map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                CleanYourPhoneError::AdbNotFound(self.executable.display().to_string())
            } else {
                CleanYourPhoneError::Io(error)
            }
        })?;

        let stdout = child.stdout.take().ok_or_else(|| {
            CleanYourPhoneError::InvalidAdbOutput("ADB stdout pipe was not available".to_owned())
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            CleanYourPhoneError::InvalidAdbOutput("ADB stderr pipe was not available".to_owned())
        })?;
        let output_limit_bytes = self.output_limit_bytes;

        let execution = async {
            tokio::try_join!(
                async { child.wait().await.map_err(CleanYourPhoneError::Io) },
                read_limited(stdout, output_limit_bytes),
                read_limited(stderr, output_limit_bytes)
            )
        };

        let (status, stdout, stderr) =
            timeout(self.command_timeout, execution)
                .await
                .map_err(|_| CleanYourPhoneError::CommandTimedOut {
                    timeout_ms: u64::try_from(self.command_timeout.as_millis()).unwrap_or(u64::MAX),
                })??;

        if !status.success() {
            return Err(CleanYourPhoneError::CommandFailed {
                code: status.code(),
                stderr: String::from_utf8_lossy(&stderr).trim().to_owned(),
            });
        }

        String::from_utf8(stdout)
            .map_err(|error| CleanYourPhoneError::InvalidAdbOutput(error.to_string()))
    }

    /// Lists installed APK paths for a package using the read-only package-manager query.
    pub async fn list_package_apk_paths(
        &self,
        device_id: &DeviceId,
        package_name: &PackageName,
    ) -> Result<Vec<String>, CleanYourPhoneError> {
        let output = self
            .run([
                OsString::from("-s"),
                OsString::from(device_id.as_str()),
                OsString::from("shell"),
                OsString::from("pm"),
                OsString::from("path"),
                OsString::from(package_name.as_str()),
            ])
            .await?;
        crate::parse_package_apk_paths(&output)
    }

    /// Copies all APK splits for one explicitly selected package to a new host directory.
    /// Remote reads are streamed with strict per-file/aggregate limits; no device write command is used.
    pub async fn extract_package_apks(
        &self,
        device_id: &DeviceId,
        package_name: &PackageName,
        destination_root: impl AsRef<Path>,
    ) -> Result<PackageApkExtraction, CleanYourPhoneError> {
        let remote_paths = self.list_package_apk_paths(device_id, package_name).await?;
        if remote_paths.is_empty() {
            return Err(CleanYourPhoneError::InvalidAdbOutput(
                "package manager returned no APK paths for the selected package".to_owned(),
            ));
        }
        if remote_paths.len() > MAX_DEVICE_APK_COUNT {
            return Err(CleanYourPhoneError::InvalidAdbOutput(format!(
                "package manager returned more than {MAX_DEVICE_APK_COUNT} APK paths"
            )));
        }

        let root = destination_root.as_ref();
        fs::create_dir_all(root).await?;
        let root = fs::canonicalize(root).await?;
        let destination = root.join(package_name.as_str());
        fs::create_dir(&destination).await?;
        let destination = fs::canonicalize(&destination).await?;

        let mut extracted: Vec<ExtractedApkFile> = Vec::with_capacity(remote_paths.len());
        let mut total_bytes = 0_u64;
        for remote_path in remote_paths {
            let filename = Path::new(&remote_path)
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| {
                    CleanYourPhoneError::InvalidAdbOutput(
                        "invalid APK filename in pm path output".to_owned(),
                    )
                })?;
            let local_path = destination.join(filename);
            let temporary_path = destination.join(format!(".{filename}.part"));
            let mut file = match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary_path)
                .await
            {
                Ok(file) => file,
                Err(error) => {
                    for item in &extracted {
                        let _ = fs::remove_file(&item.local_path).await;
                    }
                    let _ = fs::remove_dir(&destination).await;
                    return Err(CleanYourPhoneError::Io(error));
                }
            };
            let remaining = MAX_DEVICE_APK_TOTAL_BYTES.saturating_sub(total_bytes);
            let limit = MAX_DEVICE_APK_BYTES.min(remaining);
            let transfer = self
                .stream_remote_file(device_id, &remote_path, &mut file, limit)
                .await;
            let size_bytes = match transfer {
                Ok(size) => size,
                Err(error) => {
                    drop(file);
                    let _ = fs::remove_file(&temporary_path).await;
                    for item in &extracted {
                        let _ = fs::remove_file(&item.local_path).await;
                    }
                    let _ = fs::remove_dir(&destination).await;
                    return Err(error);
                }
            };
            if let Err(error) = file.flush().await {
                drop(file);
                let _ = fs::remove_file(&temporary_path).await;
                for item in &extracted {
                    let _ = fs::remove_file(&item.local_path).await;
                }
                let _ = fs::remove_dir(&destination).await;
                return Err(CleanYourPhoneError::Io(error));
            }
            if let Err(error) = file.sync_all().await {
                drop(file);
                let _ = fs::remove_file(&temporary_path).await;
                for item in &extracted {
                    let _ = fs::remove_file(&item.local_path).await;
                }
                let _ = fs::remove_dir(&destination).await;
                return Err(CleanYourPhoneError::Io(error));
            }
            drop(file);
            if let Err(error) = fs::rename(&temporary_path, &local_path).await {
                let _ = fs::remove_file(&temporary_path).await;
                for item in &extracted {
                    let _ = fs::remove_file(&item.local_path).await;
                }
                let _ = fs::remove_dir(&destination).await;
                return Err(CleanYourPhoneError::Io(error));
            }
            total_bytes = total_bytes.saturating_add(size_bytes);
            extracted.push(ExtractedApkFile {
                remote_path,
                local_path,
                size_bytes,
            });
        }

        Ok(PackageApkExtraction {
            package_name: package_name.as_str().to_owned(),
            destination,
            files: extracted,
            total_bytes,
            device_modified: false,
        })
    }

    async fn stream_remote_file(
        &self,
        device_id: &DeviceId,
        remote_path: &str,
        destination: &mut fs::File,
        max_bytes: u64,
    ) -> Result<u64, CleanYourPhoneError> {
        let mut command = Command::new(&self.executable);
        command
            .args([
                OsString::from("-s"),
                OsString::from(device_id.as_str()),
                OsString::from("exec-out"),
                OsString::from("cat"),
                OsString::from(remote_path),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = command.spawn().map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                CleanYourPhoneError::AdbNotFound(self.executable.display().to_string())
            } else {
                CleanYourPhoneError::Io(error)
            }
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            CleanYourPhoneError::InvalidAdbOutput("ADB stdout pipe unavailable".to_owned())
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            CleanYourPhoneError::InvalidAdbOutput("ADB stderr pipe unavailable".to_owned())
        })?;
        let execution = async {
            tokio::try_join!(
                async { child.wait().await.map_err(CleanYourPhoneError::Io) },
                copy_limited(stdout, destination, max_bytes),
                read_limited(stderr, self.output_limit_bytes),
            )
        };
        let (status, bytes, stderr) =
            timeout(APK_TRANSFER_TIMEOUT, execution)
                .await
                .map_err(|_| CleanYourPhoneError::CommandTimedOut {
                    timeout_ms: APK_TRANSFER_TIMEOUT.as_millis() as u64,
                })??;
        if !status.success() {
            return Err(CleanYourPhoneError::CommandFailed {
                code: status.code(),
                stderr: String::from_utf8_lossy(&stderr).trim().to_owned(),
            });
        }
        Ok(bytes)
    }

    async fn list_devices_inner(&self) -> Result<Vec<AndroidDevice>, CleanYourPhoneError> {
        let output = self
            .run([OsString::from("devices"), OsString::from("-l")])
            .await?;
        crate::parse_devices(&output)
    }

    async fn inspect_device_inner(
        &self,
        device_id: &DeviceId,
    ) -> Result<AndroidDeviceInfo, CleanYourPhoneError> {
        // getprop is a read-only Android property query. The serial remains a separate argv item.
        let output = self
            .run([
                OsString::from("-s"),
                OsString::from(device_id.as_str()),
                OsString::from("shell"),
                OsString::from("getprop"),
            ])
            .await?;

        Ok(crate::parse_device_info(device_id, &output))
    }

    async fn list_packages_inner(
        &self,
        device_id: &DeviceId,
    ) -> Result<Vec<AndroidPackage>, CleanYourPhoneError> {
        // Device serial is a single argv item. It is never placed in a shell command string.
        let output = self
            .run([
                OsString::from("-s"),
                OsString::from(device_id.as_str()),
                OsString::from("shell"),
                OsString::from("pm"),
                OsString::from("list"),
                OsString::from("packages"),
                OsString::from("-f"),
            ])
            .await?;

        crate::parse_packages(&output)
    }
    async fn inspect_package_app_ops_inner(
        &self,
        device_id: &DeviceId,
        package_name: &PackageName,
    ) -> Result<Vec<AndroidAppOp>, CleanYourPhoneError> {
        // Android's package-scoped appops get command is diagnostic/read-only.
        // Keep package and serial as validated, separate process arguments.
        let output = self
            .run([
                OsString::from("-s"),
                OsString::from(device_id.as_str()),
                OsString::from("shell"),
                OsString::from("cmd"),
                OsString::from("appops"),
                OsString::from("get"),
                OsString::from(package_name.as_str()),
            ])
            .await?;
        crate::parse_package_app_ops(&output)
    }

    async fn inspect_package_permissions_inner(
        &self,
        device_id: &DeviceId,
        package_name: &PackageName,
    ) -> Result<Vec<AndroidPermission>, CleanYourPhoneError> {
        // PackageName validation restricts characters before the remote shell receives this argv.
        // dumpsys package is diagnostic/read-only; no package manager mutation is requested.
        let output = self
            .run([
                OsString::from("-s"),
                OsString::from(device_id.as_str()),
                OsString::from("shell"),
                OsString::from("dumpsys"),
                OsString::from("package"),
                OsString::from(package_name.as_str()),
            ])
            .await?;
        crate::parse_package_permissions(&output)
    }

    /// Captures the current package version, active-user state, installed APK paths, and signer set.
    ///
    /// All ADB operations are read-only. APK files are streamed to a private temporary host
    /// directory, checked locally with `apksigner`, and removed before returning.
    async fn inspect_package_identity_inner(
        &self,
        device_id: &DeviceId,
        package_name: &PackageName,
    ) -> Result<AndroidPackageIdentity, CleanYourPhoneError> {
        let current_user_output = self
            .run([
                OsString::from("-s"),
                OsString::from(device_id.as_str()),
                OsString::from("shell"),
                OsString::from("am"),
                OsString::from("get-current-user"),
            ])
            .await?;
        let android_user_id = crate::parse_current_android_user_id(&current_user_output)?;

        let package_dump = self
            .run([
                OsString::from("-s"),
                OsString::from(device_id.as_str()),
                OsString::from("shell"),
                OsString::from("dumpsys"),
                OsString::from("package"),
                OsString::from(package_name.as_str()),
            ])
            .await?;
        let mut identity =
            crate::parse_package_identity(&package_dump, package_name, android_user_id)?;
        if !identity.installed_for_user {
            return Err(CleanYourPhoneError::InvalidAdbOutput(
                "package is not installed for the active Android user".to_owned(),
            ));
        }

        let apk_paths = self.list_package_apk_paths(device_id, package_name).await?;
        if apk_paths.is_empty() {
            return Err(CleanYourPhoneError::InvalidAdbOutput(
                "package manager returned no APK paths for the installed package".to_owned(),
            ));
        }
        let code_path_prefix = format!("{}/", identity.code_path.trim_end_matches('/'));
        if apk_paths
            .iter()
            .any(|path| !path.starts_with(&code_path_prefix))
        {
            return Err(CleanYourPhoneError::InvalidAdbOutput(
                "installed APK paths do not belong to the package code path".to_owned(),
            ));
        }

        let temporary_root = create_private_identity_temp_dir()?;
        let observation = async {
            let extraction = self
                .extract_package_apks(device_id, package_name, &temporary_root)
                .await?;
            if extraction.files.len() != apk_paths.len() {
                return Err(CleanYourPhoneError::InvalidAdbOutput(
                    "APK extraction did not return every package split".to_owned(),
                ));
            }

            let extracted_paths = extraction
                .files
                .iter()
                .map(|file| file.remote_path.clone())
                .collect::<Vec<_>>();
            if extracted_paths != apk_paths {
                return Err(CleanYourPhoneError::InvalidAdbOutput(
                    "APK paths changed while the package files were being extracted".to_owned(),
                ));
            }

            let mut expected_signers: Option<Vec<String>> = None;
            for file in &extraction.files {
                let metadata = self.apk_metadata.inspect(&file.local_path).await.map_err(|error| {
                    CleanYourPhoneError::InvalidAdbOutput(format!(
                        "could not inspect installed APK package metadata: {error}"
                    ))
                })?;
                let extracted_version = metadata
                    .version_code
                    .as_deref()
                    .and_then(|value| value.parse::<u64>().ok());
                if metadata.package_name.as_deref() != Some(package_name.as_str())
                    || extracted_version != Some(identity.version_code)
                {
                    return Err(CleanYourPhoneError::InvalidAdbOutput(
                        "extracted APK package/version does not match the PackageManager observation".to_owned(),
                    ));
                }

                let report = self.apk_signer.verify(&file.local_path).await.map_err(|error| {
                    CleanYourPhoneError::InvalidAdbOutput(format!(
                        "could not verify installed APK signer identity: {error}"
                    ))
                })?;
                if !report.verified || report.signer_count == 0 {
                    return Err(CleanYourPhoneError::InvalidAdbOutput(
                        "installed APK did not provide a verified signer identity".to_owned(),
                    ));
                }

                let mut split_signers = BTreeSet::new();
                for signer in report.signers {
                    let digest = signer.sha256_digest.ok_or_else(|| {
                        CleanYourPhoneError::InvalidAdbOutput(
                            "installed APK signer is missing a SHA-256 certificate digest".to_owned(),
                        )
                    })?;
                    let normalized = digest
                        .chars()
                        .filter(|character| *character != ':')
                        .collect::<String>()
                        .to_ascii_lowercase();
                    if normalized.len() != 64
                        || !normalized.bytes().all(|byte| byte.is_ascii_hexdigit())
                        || !split_signers.insert(normalized)
                    {
                        return Err(CleanYourPhoneError::InvalidAdbOutput(
                            "installed APK signer set contains an invalid or duplicate digest".to_owned(),
                        ));
                    }
                }
                if split_signers.len() != report.signer_count {
                    return Err(CleanYourPhoneError::InvalidAdbOutput(
                        "installed APK signer count does not match its certificate digests".to_owned(),
                    ));
                }
                let split_signers = split_signers.into_iter().collect::<Vec<_>>();
                if let Some(expected) = &expected_signers {
                    if expected != &split_signers {
                        return Err(CleanYourPhoneError::InvalidAdbOutput(
                            "base and split APK signer identities do not agree".to_owned(),
                        ));
                    }
                } else {
                    expected_signers = Some(split_signers);
                }
            }

            let signer_sha256 = expected_signers.ok_or_else(|| {
                CleanYourPhoneError::InvalidAdbOutput(
                    "installed package signer identity could not be established".to_owned(),
                )
            })?;

            // Re-read package-manager identity and APK paths after extracting/verifying files.
            // This rejects an update or user switch during this multi-command observation.
            let user_after = self
                .run([
                    OsString::from("-s"),
                    OsString::from(device_id.as_str()),
                    OsString::from("shell"),
                    OsString::from("am"),
                    OsString::from("get-current-user"),
                ])
                .await?;
            if crate::parse_current_android_user_id(&user_after)? != android_user_id {
                return Err(CleanYourPhoneError::InvalidAdbOutput(
                    "active Android user changed while package identity was being collected".to_owned(),
                ));
            }
            let package_after = self
                .run([
                    OsString::from("-s"),
                    OsString::from(device_id.as_str()),
                    OsString::from("shell"),
                    OsString::from("dumpsys"),
                    OsString::from("package"),
                    OsString::from(package_name.as_str()),
                ])
                .await?;
            let metadata_after =
                crate::parse_package_identity(&package_after, package_name, android_user_id)?;
            let paths_after = self.list_package_apk_paths(device_id, package_name).await?;
            let mut initial_metadata = identity.clone();
            initial_metadata.apk_paths.clear();
            initial_metadata.signer_sha256.clear();
            if metadata_after != initial_metadata || paths_after != apk_paths {
                return Err(CleanYourPhoneError::InvalidAdbOutput(
                    "package version, installation state, or APK path changed during identity inspection".to_owned(),
                ));
            }

            identity.apk_paths = apk_paths;
            identity.signer_sha256 = signer_sha256;
            Ok(identity)
        }
        .await;

        let cleanup = fs::remove_dir_all(&temporary_root).await;
        match (observation, cleanup) {
            (Err(error), Ok(())) => Err(error),
            (Err(error), Err(cleanup_error)) => Err(CleanYourPhoneError::InvalidAdbOutput(
                format!("{error}; temporary APK cleanup also failed: {cleanup_error}"),
            )),
            (Ok(_), Err(cleanup_error)) => Err(CleanYourPhoneError::Io(cleanup_error)),
            (Ok(identity), Ok(())) => Ok(identity),
        }
    }
}

static NEXT_IDENTITY_TEMP_DIR: AtomicU64 = AtomicU64::new(1);

fn create_private_identity_temp_dir() -> Result<PathBuf, CleanYourPhoneError> {
    for _ in 0..32 {
        let sequence = NEXT_IDENTITY_TEMP_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "cleanyourphone-identity-{}-{sequence}",
            std::process::id()
        ));
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(CleanYourPhoneError::Io(error)),
        }
    }
    Err(CleanYourPhoneError::InvalidAdbOutput(
        "could not allocate a unique temporary directory for package identity inspection"
            .to_owned(),
    ))
}

async fn copy_limited<R>(
    mut reader: R,
    destination: &mut fs::File,
    limit_bytes: u64,
) -> Result<u64, CleanYourPhoneError>
where
    R: AsyncRead + Unpin,
{
    let mut total = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            break;
        }
        let next = total.saturating_add(count as u64);
        if next > limit_bytes {
            return Err(CleanYourPhoneError::OutputLimitExceeded {
                limit_bytes: usize::try_from(limit_bytes).unwrap_or(usize::MAX),
            });
        }
        destination.write_all(&buffer[..count]).await?;
        total = next;
    }
    Ok(total)
}

async fn read_limited<R>(mut reader: R, limit_bytes: usize) -> Result<Vec<u8>, CleanYourPhoneError>
where
    R: AsyncRead + Unpin,
{
    let mut output = Vec::with_capacity(limit_bytes.min(64 * 1024));
    let mut buffer = [0_u8; 8 * 1024];

    loop {
        let bytes_read = reader.read(&mut buffer).await?;
        if bytes_read == 0 {
            break;
        }

        if output.len().saturating_add(bytes_read) > limit_bytes {
            return Err(CleanYourPhoneError::OutputLimitExceeded { limit_bytes });
        }
        output.extend_from_slice(&buffer[..bytes_read]);
    }

    Ok(output)
}

#[async_trait::async_trait]
impl DeviceBackend for AdbClient {
    async fn list_devices(&self) -> Result<Vec<AndroidDevice>, CleanYourPhoneError> {
        self.list_devices_inner().await
    }

    async fn inspect_device(
        &self,
        device_id: &DeviceId,
    ) -> Result<AndroidDeviceInfo, CleanYourPhoneError> {
        self.inspect_device_inner(device_id).await
    }

    async fn list_packages(
        &self,
        device_id: &DeviceId,
    ) -> Result<Vec<AndroidPackage>, CleanYourPhoneError> {
        self.list_packages_inner(device_id).await
    }

    async fn inspect_package_app_ops(
        &self,
        device_id: &DeviceId,
        package_name: &PackageName,
    ) -> Result<Vec<AndroidAppOp>, CleanYourPhoneError> {
        self.inspect_package_app_ops_inner(device_id, package_name)
            .await
    }

    async fn inspect_package_permissions(
        &self,
        device_id: &DeviceId,
        package_name: &PackageName,
    ) -> Result<Vec<AndroidPermission>, CleanYourPhoneError> {
        self.inspect_package_permissions_inner(device_id, package_name)
            .await
    }

    async fn inspect_package_identity(
        &self,
        device_id: &DeviceId,
        package_name: &PackageName,
    ) -> Result<Option<AndroidPackageIdentity>, CleanYourPhoneError> {
        self.inspect_package_identity_inner(device_id, package_name)
            .await
            .map(Some)
    }
}
