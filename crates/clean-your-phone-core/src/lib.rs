//! Platform-independent domain types and read-only ports.
//! This crate contains no ADB process execution or device-mutating API.
pub mod error;
pub mod models;
pub mod ports;
pub use error::CleanYourPhoneError;
pub use models::{AndroidDevice, AndroidPackage, DeviceConnectionState, DeviceId, PackageOrigin};
pub use ports::DeviceBackend;
