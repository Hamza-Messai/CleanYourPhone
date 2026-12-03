//! Platform-independent domain types, safety policy, audit contracts, and read-only ports.
//! This crate contains no ADB process execution or device-mutating API.

pub mod audit;
pub mod error;
pub mod identity;
pub mod models;
pub mod policy;
pub mod ports;

pub use audit::{AuditEvent, AuditEventKind, AuditRecord};
pub use error::CleanYourPhoneError;
pub use identity::{
    IdentityError, LocalOperator, LocalOperatorId, LocalOperatorSession, SessionId,
};
pub use models::{
    AndroidAppOp, AndroidDevice, AndroidDeviceInfo, AndroidPackage, AndroidPackageIdentity, AndroidPermission,
    DeviceConnectionState, DeviceId, PackageName, PackageOrigin,
};
pub use policy::{PolicyDecision, PolicyReason, RequestedOperation, RiskTier, SafetyPolicy};
pub use ports::{AuditSink, DeviceBackend};
