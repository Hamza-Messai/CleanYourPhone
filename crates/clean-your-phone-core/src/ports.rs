use crate::{AndroidDevice, AndroidPackage, CleanYourPhoneError, DeviceId};
use async_trait::async_trait;

/// Read-only device access required by the initial application layer.
///
/// Mutation methods are intentionally absent.
#[async_trait]
pub trait DeviceBackend: Send + Sync {
    async fn list_devices(&self) -> Result<Vec<AndroidDevice>, CleanYourPhoneError>;

    async fn list_packages(
        &self,
        device_id: &DeviceId,
    ) -> Result<Vec<AndroidPackage>, CleanYourPhoneError>;
}
