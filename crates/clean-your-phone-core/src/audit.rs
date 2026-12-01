//! Typed audit events shared by application services and future durable stores.

use serde::{Deserialize, Serialize};

/// Events recorded by the initial read-only inspection service.
///
/// Event payloads intentionally omit package names, APK paths, account data, and raw device
/// serials. Durable storage and retention policy will be introduced in a later phase.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "event")]
pub enum AuditEventKind {
    DeviceDiscoveryCompleted { reported_device_count: usize },
    DeviceInspectionCompleted,
    PackageInventoryCompleted { package_count: usize },
    PackagePermissionsInspected { permission_count: usize },
    PackageAppOpsInspected { operation_count: usize },
    PreflightCaptured { target_package_count: usize },
    PreflightRejected,
    PreExecutionCheckPassed { target_package_count: usize },
    PreExecutionCheckRejected,
}

/// A timestamped event before the audit sink assigns its local sequence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub occurred_at_unix_ms: u64,
    pub kind: AuditEventKind,
}

/// An audit event assigned an order within one audit store.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub sequence: u64,
    pub event: AuditEvent,
}
