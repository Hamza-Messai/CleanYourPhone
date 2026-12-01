use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use clean_your_phone_core::{
    AndroidAppOp, AndroidDevice, AndroidDeviceInfo, AndroidPackage, AndroidPermission, PackageName, CleanYourPhoneError, DeviceBackend, DeviceId,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
    time::timeout,
};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_OUTPUT_LIMIT: usize = 8 * 1024 * 1024;

/// Executes a narrowly allow-listed set of read-only ADB commands.
#[derive(Clone, Debug)]
pub struct AdbClient {
    executable: PathBuf,
    command_timeout: Duration,
    output_limit_bytes: usize,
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
        self.inspect_package_app_ops_inner(device_id, package_name).await
    }

    async fn inspect_package_permissions(
        &self,
        device_id: &DeviceId,
        package_name: &PackageName,
    ) -> Result<Vec<AndroidPermission>, CleanYourPhoneError> {
        self.inspect_package_permissions_inner(device_id, package_name).await
    }
}
