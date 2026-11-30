use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    time::Duration,
};

use clean_your_phone_core::{
    AndroidDevice, AndroidPackage, CleanYourPhoneError, DeviceBackend, DeviceId,
};
use tokio::{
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
    /// Uses the `adb` executable resolved from the host PATH.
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

    /// Sets the combined stdout/stderr size limit.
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
            .kill_on_drop(true);

        let output = timeout(self.command_timeout, command.output())
            .await
            .map_err(|_| CleanYourPhoneError::CommandTimedOut {
                timeout_ms: u64::try_from(self.command_timeout.as_millis()).unwrap_or(u64::MAX),
            })?
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    CleanYourPhoneError::AdbNotFound(self.executable.display().to_string())
                } else {
                    CleanYourPhoneError::Io(error)
                }
            })?;

        let total_bytes = output.stdout.len().saturating_add(output.stderr.len());
        if total_bytes > self.output_limit_bytes {
            return Err(CleanYourPhoneError::OutputLimitExceeded {
                limit_bytes: self.output_limit_bytes,
            });
        }

        if !output.status.success() {
            return Err(CleanYourPhoneError::CommandFailed {
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            });
        }

        String::from_utf8(output.stdout)
            .map_err(|error| CleanYourPhoneError::InvalidAdbOutput(error.to_string()))
    }

    async fn list_devices_inner(&self) -> Result<Vec<AndroidDevice>, CleanYourPhoneError> {
        let output = self.run([OsString::from("devices"), OsString::from("-l")]).await?;
        crate::parse_devices(&output)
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
}

#[async_trait::async_trait]
impl DeviceBackend for AdbClient {
    async fn list_devices(&self) -> Result<Vec<AndroidDevice>, CleanYourPhoneError> {
        self.list_devices_inner().await
    }

    async fn list_packages(
        &self,
        device_id: &DeviceId,
    ) -> Result<Vec<AndroidPackage>, CleanYourPhoneError> {
        self.list_packages_inner(device_id).await
    }
}
