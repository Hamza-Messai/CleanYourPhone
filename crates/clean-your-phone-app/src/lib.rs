//! Shared application use cases for the CLI, MCP server, and future desktop UI.
//!
//! Interface crates call this layer instead of implementing device workflows themselves.
//! Only read-only use cases are exposed during the core-foundation phase.

use std::{
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::analysis::{
    AnalysisServiceError, DeviceAnalysisReport, analyze_inventory, create_cleanup_plan,
};
use clean_your_phone_knowledge::{DeviceFacts, KnowledgePack, resolve_profiles};

use clean_your_phone_core::{
    AndroidAppOp, AndroidDevice, AndroidDeviceInfo, AndroidPackage, AuditEvent, AuditEventKind,
    AuditRecord, AuditSink, CleanYourPhoneError, DeviceBackend, DeviceId, PackageName,
};

/// In-memory append-only audit log for the current application process.
///
/// The log stores only event counts and timestamps. It deliberately excludes package names,
/// APK paths, raw device serials, and other personal device data. It is not durable across runs.
#[derive(Clone, Debug)]
pub struct InMemoryAuditLog {
    state: Arc<Mutex<AuditLogState>>,
    capacity: usize,
}

const DEFAULT_AUDIT_CAPACITY: usize = 10_000;

impl Default for InMemoryAuditLog {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(AuditLogState::default())),
            capacity: DEFAULT_AUDIT_CAPACITY,
        }
    }
}

#[derive(Debug, Default)]
struct AuditLogState {
    next_sequence: u64,
    records: Vec<AuditRecord>,
}

impl InMemoryAuditLog {
    /// Creates a bounded audit log. Capacity must be positive; records are never silently evicted.
    pub fn with_capacity(capacity: usize) -> Result<Self, CleanYourPhoneError> {
        if capacity == 0 {
            return Err(CleanYourPhoneError::AuditFailure(
                "audit capacity must be greater than zero".to_owned(),
            ));
        }
        Ok(Self {
            state: Arc::new(Mutex::new(AuditLogState::default())),
            capacity,
        })
    }

    /// Returns a snapshot of all records currently held by this process.
    pub fn records(&self) -> Result<Vec<AuditRecord>, CleanYourPhoneError> {
        let state = self
            .state
            .lock()
            .map_err(|error| CleanYourPhoneError::AuditFailure(error.to_string()))?;
        Ok(state.records.clone())
    }
}

impl AuditSink for InMemoryAuditLog {
    fn append(&self, event: AuditEvent) -> Result<AuditRecord, CleanYourPhoneError> {
        let mut state = self
            .state
            .lock()
            .map_err(|error| CleanYourPhoneError::AuditFailure(error.to_string()))?;

        if state.records.len() >= self.capacity {
            return Err(CleanYourPhoneError::AuditFailure(
                "in-memory audit capacity reached; no records were evicted".to_owned(),
            ));
        }

        let sequence = state
            .next_sequence
            .checked_add(1)
            .ok_or_else(|| CleanYourPhoneError::AuditFailure("sequence overflow".to_owned()))?;

        let record = AuditRecord { sequence, event };
        state.records.push(record.clone());
        state.next_sequence = sequence;
        Ok(record)
    }
}

/// Coordinates read-only Android inspection through a replaceable device backend.
#[derive(Clone)]
pub struct InspectionService<B> {
    backend: B,
    audit: InMemoryAuditLog,
}

impl<B> InspectionService<B>
where
    B: DeviceBackend,
{
    /// Creates an inspection service with an in-memory audit log.
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            audit: InMemoryAuditLog::default(),
        }
    }

    /// Returns a clone of the process-local audit log handle.
    pub fn audit_log(&self) -> InMemoryAuditLog {
        self.audit.clone()
    }

    /// Discovers devices reported by the configured backend.
    pub async fn discover_devices(&self) -> Result<Vec<AndroidDevice>, CleanYourPhoneError> {
        let devices = self.backend.list_devices().await?;
        self.audit.append(AuditEvent {
            occurred_at_unix_ms: current_unix_time_ms(),
            kind: AuditEventKind::DeviceDiscoveryCompleted {
                reported_device_count: devices.len(),
            },
        })?;
        Ok(devices)
    }

    /// Reads an allow-listed set of Android build and product properties.
    pub async fn inspect_device(
        &self,
        device_id: &DeviceId,
    ) -> Result<AndroidDeviceInfo, CleanYourPhoneError> {
        let info = self.backend.inspect_device(device_id).await?;
        self.audit.append(AuditEvent {
            occurred_at_unix_ms: current_unix_time_ms(),
            kind: AuditEventKind::DeviceInspectionCompleted,
        })?;
        Ok(info)
    }

    /// Runs read-only inventory analysis and creates a non-executable proposed plan.
    /// This method never sends a device-changing ADB command.
    pub async fn analyze_device(
        &self,
        device_id: &DeviceId,
        packs: &[KnowledgePack],
        plan_id: impl Into<String>,
    ) -> Result<DeviceAnalysisReport, AnalysisServiceError> {
        let info = self.inspect_device(device_id).await?;
        let packages = self.inspect_packages(device_id).await?;
        let facts = DeviceFacts {
            api_level: info.api_level,
            manufacturer: info.manufacturer,
            model: info.model,
            product: info.product,
            device_codename: info.device,
            build_fingerprint: info.build_fingerprint,
        };
        let profile = resolve_profiles(packs, &facts)?;
        let findings = analyze_inventory(&packages, packs, &facts)?;
        let created_at_unix_ms = current_unix_time_ms();
        let cleanup_plan =
            create_cleanup_plan(plan_id, device_id.clone(), created_at_unix_ms, &findings);
        Ok(DeviceAnalysisReport {
            profile,
            findings,
            cleanup_plan,
        })
    }

    /// Reads package-scoped AppOps modes without changing them.
    /// AppOps are operational policy observations, not proof of actual data access.
    pub async fn inspect_package_app_ops(
        &self,
        device_id: &DeviceId,
        package_name: &PackageName,
    ) -> Result<Vec<AndroidAppOp>, CleanYourPhoneError> {
        let operations = self
            .backend
            .inspect_package_app_ops(device_id, package_name)
            .await?;
        self.audit.append(AuditEvent {
            occurred_at_unix_ms: current_unix_time_ms(),
            kind: AuditEventKind::PackageAppOpsInspected {
                operation_count: operations.len(),
            },
        })?;
        Ok(operations)
    }

    /// Inspects requested and reported grant state for one explicitly selected package.
    /// Permission inspection is read-only; output does not prove an app actually accessed data.
    pub async fn inspect_package_permissions(
        &self,
        device_id: &DeviceId,
        package_name: &PackageName,
    ) -> Result<Vec<privacy::PermissionFinding>, CleanYourPhoneError> {
        let permissions = self
            .backend
            .inspect_package_permissions(device_id, package_name)
            .await?;
        self.audit.append(AuditEvent {
            occurred_at_unix_ms: current_unix_time_ms(),
            kind: AuditEventKind::PackagePermissionsInspected {
                permission_count: permissions.len(),
            },
        })?;
        Ok(privacy::assess_permissions(permissions))
    }

    /// Lists visible installed packages for one explicitly selected device.
    pub async fn inspect_packages(
        &self,
        device_id: &DeviceId,
    ) -> Result<Vec<AndroidPackage>, CleanYourPhoneError> {
        let packages = self.backend.list_packages(device_id).await?;
        self.audit.append(AuditEvent {
            occurred_at_unix_ms: current_unix_time_ms(),
            kind: AuditEventKind::PackageInventoryCompleted {
                package_count: packages.len(),
            },
        })?;
        Ok(packages)
    }
}

fn current_unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use clean_your_phone_core::{
        AndroidDevice, AndroidDeviceInfo, AndroidPackage, AndroidPermission, AuditEventKind,
        CleanYourPhoneError, DeviceConnectionState, DeviceId, PackageName, PackageOrigin,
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

        async fn inspect_device(
            &self,
            device_id: &DeviceId,
        ) -> Result<AndroidDeviceInfo, CleanYourPhoneError> {
            Ok(AndroidDeviceInfo {
                id: device_id.clone(),
                api_level: Some(32),
                android_release: Some("12".to_owned()),
                manufacturer: Some("Xiaomi".to_owned()),
                model: Some("Redmi Note 9S".to_owned()),
                product: Some("curtana_global".to_owned()),
                device: Some("curtana".to_owned()),
                build_id: Some("V14.0.3.0.SJWMIXM".to_owned()),
                build_fingerprint: None,
                security_patch: None,
            })
        }

        async fn inspect_package_app_ops(
            &self,
            device_id: &DeviceId,
            package_name: &PackageName,
        ) -> Result<Vec<AndroidAppOp>, CleanYourPhoneError> {
            assert_eq!(device_id.as_str(), "test-device");
            assert_eq!(package_name.as_str(), "com.example.app");
            Ok(vec![AndroidAppOp {
                operation: "CAMERA".into(),
                mode: "allow".into(),
            }])
        }

        async fn inspect_package_permissions(
            &self,
            device_id: &DeviceId,
            package_name: &PackageName,
        ) -> Result<Vec<AndroidPermission>, CleanYourPhoneError> {
            assert_eq!(device_id.as_str(), "test-device");
            assert_eq!(package_name.as_str(), "com.example.app");
            Ok(vec![AndroidPermission {
                name: "android.permission.CAMERA".into(),
                requested: true,
                granted: Some(true),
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
    async fn discovery_uses_the_backend_port_and_records_audit_event() {
        let service = InspectionService::new(FakeBackend);
        let devices = service.discover_devices().await.unwrap();

        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].model.as_deref(), Some("Test Model"));

        let audit = service.audit_log().records().unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(
            audit[0].event.kind,
            AuditEventKind::DeviceDiscoveryCompleted {
                reported_device_count: 1
            }
        );
    }

    #[tokio::test]
    async fn device_inspection_returns_allow_listed_metadata_and_audits() {
        let service = InspectionService::new(FakeBackend);
        let device_id = DeviceId::new("test-device").unwrap();
        let info = service.inspect_device(&device_id).await.unwrap();

        assert_eq!(info.api_level, Some(32));
        assert_eq!(info.manufacturer.as_deref(), Some("Xiaomi"));
        assert_eq!(info.model.as_deref(), Some("Redmi Note 9S"));

        let audit = service.audit_log().records().unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(
            audit[0].event.kind,
            AuditEventKind::DeviceInspectionCompleted
        );
    }

    #[tokio::test]
    async fn package_inspection_requires_an_explicit_device_id_and_audits_count_only() {
        let service = InspectionService::new(FakeBackend);
        let device_id = DeviceId::new("test-device").unwrap();
        let packages = service.inspect_packages(&device_id).await.unwrap();

        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].package_name, "com.example.app");
        assert_eq!(packages[0].origin, PackageOrigin::User);

        let audit = service.audit_log().records().unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(
            audit[0].event.kind,
            AuditEventKind::PackageInventoryCompleted { package_count: 1 }
        );
    }

    #[tokio::test]
    async fn appops_inspection_returns_modes_and_audits_only_count() {
        let service = InspectionService::new(FakeBackend);
        let device_id = DeviceId::new("test-device").unwrap();
        let package_name = PackageName::new("com.example.app").unwrap();
        let operations = service
            .inspect_package_app_ops(&device_id, &package_name)
            .await
            .unwrap();
        assert_eq!(
            operations,
            vec![AndroidAppOp {
                operation: "CAMERA".into(),
                mode: "allow".into()
            }]
        );
        let audit = service.audit_log().records().unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(
            audit[0].event.kind,
            AuditEventKind::PackageAppOpsInspected { operation_count: 1 }
        );
    }

    #[tokio::test]
    async fn permission_inspection_classifies_sensitivity_and_audits_count_only() {
        let service = InspectionService::new(FakeBackend);
        let device_id = DeviceId::new("test-device").unwrap();
        let package_name = PackageName::new("com.example.app").unwrap();
        let findings = service
            .inspect_package_permissions(&device_id, &package_name)
            .await
            .unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].sensitivity,
            privacy::PermissionSensitivity::High
        );
        assert_eq!(findings[0].granted, Some(true));
        let audit = service.audit_log().records().unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(
            audit[0].event.kind,
            AuditEventKind::PackagePermissionsInspected {
                permission_count: 1
            }
        );
    }

    #[test]
    fn audit_log_sequence_is_monotonic_and_clones_share_state() {
        let first = InMemoryAuditLog::default();
        let second = first.clone();
        let event = AuditEvent {
            occurred_at_unix_ms: 1,
            kind: AuditEventKind::DeviceDiscoveryCompleted {
                reported_device_count: 0,
            },
        };

        let record = first.append(event).unwrap();
        assert_eq!(record.sequence, 1);
        assert_eq!(second.records().unwrap().len(), 1);
    }

    #[test]
    fn bounded_audit_log_rejects_capacity_without_eviction() {
        let log = InMemoryAuditLog::with_capacity(1).unwrap();
        let event = AuditEvent {
            occurred_at_unix_ms: 10,
            kind: AuditEventKind::DeviceInspectionCompleted,
        };
        log.append(event.clone()).unwrap();
        assert!(log.append(event).is_err());
        let records = log.records().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].sequence, 1);
    }

    #[test]
    fn audit_sequences_remain_ordered_across_cloned_handles() {
        let first = InMemoryAuditLog::with_capacity(2).unwrap();
        let second = first.clone();
        let event = |occurred_at_unix_ms| AuditEvent {
            occurred_at_unix_ms,
            kind: AuditEventKind::PreflightRejected,
        };

        assert_eq!(first.append(event(10)).unwrap().sequence, 1);
        assert_eq!(second.append(event(20)).unwrap().sequence, 2);
        let records = first.records().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].event.occurred_at_unix_ms, 10);
        assert_eq!(records[1].event.occurred_at_unix_ms, 20);
    }

    #[test]
    fn audit_event_serialization_contains_only_declared_count_fields() {
        let event = AuditEvent {
            occurred_at_unix_ms: 123,
            kind: AuditEventKind::PreflightCaptured {
                target_package_count: 3,
            },
        };
        let serialized = serde_json::to_string(&event).unwrap();
        assert!(serialized.contains("target_package_count"));
        assert!(!serialized.contains("package_name"));
        assert!(!serialized.contains("device_serial"));
        assert!(!serialized.contains("challenge_id"));
    }

    #[test]
    fn audit_sequence_overflow_fails_without_appending_a_record() {
        let log = InMemoryAuditLog::with_capacity(2).unwrap();
        {
            let mut state = log.state.lock().unwrap();
            state.next_sequence = u64::MAX;
        }
        let event = AuditEvent {
            occurred_at_unix_ms: 456,
            kind: AuditEventKind::PreflightRejected,
        };

        assert!(matches!(
            log.append(event),
            Err(CleanYourPhoneError::AuditFailure(message)) if message == "sequence overflow"
        ));
        assert!(log.records().unwrap().is_empty());
    }

    #[test]
    fn bounded_audit_log_requires_positive_capacity() {
        assert!(InMemoryAuditLog::with_capacity(0).is_err());
    }
}

pub mod analysis;
pub mod approval;
pub mod approval_flow;
pub mod durable_approval_storage;
pub mod integrity_audit;
pub mod host_trust;
pub mod pre_execution_guard;
pub mod preflight;
pub mod privacy;
pub mod repository_client;
pub mod session;
pub mod signed_knowledge;
pub mod trust;

pub mod repository_refresh;
pub mod repository_runtime;
pub mod repository_storage;
