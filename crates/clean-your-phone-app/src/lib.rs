//! Shared application use cases for the CLI, MCP server, and future desktop UI.
//!
//! Interface crates call this layer instead of implementing device workflows themselves.
//! Only read-only use cases are exposed during the core-foundation phase.

use clean_your_phone_core::{
    AndroidDevice, AndroidPackage, CleanYourPhoneError, DeviceBackend, DeviceId,
};

/// Coordinates read-only Android inspection through a replaceable device backend.
#[derive(Clone)]
pub struct InspectionService<B> {
    backend: B,
}

impl<B> InspectionService<B>
where
    B: DeviceBackend,
{
    /// Creates an inspection service around an infrastructure adapter.
    pub fn new(backend: B) -> Self {
        Self { backend }
    }

    /// Discovers devices reported by the configured backend.
    pub async fn discover_devices(&self) -> Result<Vec<AndroidDevice>, CleanYourPhoneError> {
        self.backend.list_devices().await
    }

    /// Lists visible installed packages for one explicitly selected device.
    pub async fn inspect_packages(
        &self,
        device_id: &DeviceId,
    ) -> Result<Vec<AndroidPackage>, CleanYourPhoneError> {
        self.backend.list_packages(device_id).await
    }
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use clean_your_phone_core::{
        AndroidDevice, AndroidPackage, CleanYourPhoneError, DeviceConnectionState, DeviceId,
        PackageOrigin,
    };

    use super::*;

    struct FakeBackend;

    #[async_trait]
    impl DeviceBackend for FakeBackend {
        async fn list_devices(&self) -> Result<Vec<AndroidDevice>, CleanYourPhoneError> {
            Ok(vec![AndroidDevice {
                id: DeviceId::new("test-device").expect("fixture serial is valid"),
                state: DeviceConnectionState::Device,
                product: Some("test_product".to_owned()),
                model: Some("Test Model".to_owned()),
                device: Some("test_device".to_owned()),
                transport_id: Some(1),
            }])
        }

        async fn list_packages(
            &self,
            device_id: &DeviceId,
        ) -> Result<Vec<AndroidPackage>, CleanYourPhoneError> {
            assert_eq!(device_id.as_str(), "test-device");
            Ok(vec![AndroidPackage {
                package_name: "com.example.app".to_owned(),
                apk_path: Some("/data/app/example/base.apk".to_owned()),
                origin: PackageOrigin::User,
            }])
        }
    }

    #[tokio::test]
    async fn discovery_uses_the_backend_port() {
        let service = InspectionService::new(FakeBackend);
        let devices = service.discover_devices().await.unwrap();

        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].model.as_deref(), Some("Test Model"));
    }

    #[tokio::test]
    async fn package_inspection_requires_an_explicit_device_id() {
        let service = InspectionService::new(FakeBackend);
        let device_id = DeviceId::new("test-device").unwrap();
        let packages = service.inspect_packages(&device_id).await.unwrap();

        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].package_name, "com.example.app");
        assert_eq!(packages[0].origin, PackageOrigin::User);
    }
}
