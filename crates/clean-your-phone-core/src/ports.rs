use crate::{
    AndroidAppOp, AndroidDevice, AndroidDeviceInfo, AndroidPackage, AndroidPackageIdentity,
    AndroidPermission, AuditEvent, AuditRecord, CleanYourPhoneError, DeviceId, PackageName,
};
use async_trait::async_trait;

/// Read-only device access required by the initial application layer.
///
/// Mutation methods are intentionally absent.
#[async_trait]
pub trait DeviceBackend: Send + Sync {
    async fn list_devices(&self) -> Result<Vec<AndroidDevice>, CleanYourPhoneError>;

    async fn inspect_device(
        &self,
        device_id: &DeviceId,
    ) -> Result<AndroidDeviceInfo, CleanYourPhoneError>;

    async fn list_packages(
        &self,
        device_id: &DeviceId,
    ) -> Result<Vec<AndroidPackage>, CleanYourPhoneError>;

    async fn inspect_package_app_ops(
        &self,
        device_id: &DeviceId,
        package_name: &PackageName,
    ) -> Result<Vec<AndroidAppOp>, CleanYourPhoneError>;

    async fn inspect_package_permissions(
        &self,
        device_id: &DeviceId,
        package_name: &PackageName,
    ) -> Result<Vec<AndroidPermission>, CleanYourPhoneError>;

    /// Collects current version, user state, APK paths, and signer identity. Backends
    /// without complete read-only coverage return None; preflight must fail closed.
    async fn inspect_package_identity(
        &self,
        _device_id: &DeviceId,
        _package_name: &PackageName,
    ) -> Result<Option<AndroidPackageIdentity>, CleanYourPhoneError> {
        Ok(None)
    }
}

/// Append-only audit sink port.
///
/// Implementations should not silently discard failed writes. The first release uses an
/// in-memory implementation; a later persistence adapter can implement this same contract.
pub trait AuditSink: Send + Sync {
    fn append(&self, event: AuditEvent) -> Result<AuditRecord, CleanYourPhoneError>;
}
