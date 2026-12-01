use thiserror::Error;

/// Errors shared by the domain and infrastructure adapters.
#[derive(Debug, Error)]
pub enum CleanYourPhoneError {
    #[error("invalid Android device serial: {0}")]
    InvalidDeviceId(String),

    #[error("invalid Android package name: {0}")]
    InvalidPackageName(String),

    #[error("ADB executable was not found: {0}")]
    AdbNotFound(String),

    #[error("ADB command timed out after {timeout_ms} ms")]
    CommandTimedOut { timeout_ms: u64 },

    #[error("ADB command failed (exit code: {code:?}): {stderr}")]
    CommandFailed {
        code: Option<i32>,
        stderr: String,
    },

    #[error("ADB output exceeded the configured limit of {limit_bytes} bytes")]
    OutputLimitExceeded { limit_bytes: usize },

    #[error("invalid ADB output: {0}")]
    InvalidAdbOutput(String),

    #[error("audit storage failed: {0}")]
    AuditFailure(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
