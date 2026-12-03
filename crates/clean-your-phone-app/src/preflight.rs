//! Read-only device and package precondition snapshots for a future executor.
//!
//! This module never performs a device mutation. Its evidence is process-local and is not an
//! authorization token; callers must validate the trusted approval immediately before use.

use clean_your_phone_core::{
    AndroidDevice, AndroidDeviceInfo, AndroidPackage, AndroidPackageIdentity, CleanYourPhoneError,
    DeviceBackend, DeviceConnectionState, DeviceId, PackageName,
};
use sha2::Digest;
use thiserror::Error;

use crate::{
    analysis::CleanupPlan,
    approval::{ApprovalStatus, PlanApprovalRecord, plan_digest},
};

/// Errors encountered while capturing or rechecking read-only execution preconditions.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum DevicePreflightError {
    #[error("device backend inspection failed: {0}")]
    Backend(String),
    #[error("cleanup plan is not eligible for preflight")]
    InvalidPlan,
    #[error("approval does not bind to this exact cleanup plan and device")]
    ApprovalBindingMismatch,
    #[error("approval was invalidated")]
    ApprovalInvalidated,
    #[error("approval has not become valid yet")]
    ApprovalNotYetValid,
    #[error("approval has expired")]
    ApprovalExpired,
    #[error("approval does not contain trusted human-confirmation evidence")]
    ApprovalNotTrusted,
    #[error("selected device is not connected")]
    DeviceUnavailable,
    #[error("selected device appears more than once in the current device list")]
    AmbiguousDevice,
    #[error("selected device is connected but not in the ready state")]
    DeviceNotReady,
    #[error("device inspection returned a different device identity")]
    DeviceIdentityMismatch,
    #[error("required package is not installed: {0}")]
    PackageNotInstalled(String),
    #[error("device package inventory contains a duplicate package entry: {0}")]
    DuplicatePackageObservation(String),
    #[error("complete live package identity is unavailable for: {0}")]
    PackageIdentityUnavailable(String),
    #[error("live package version, signer, APK path, or user state changed: {0}")]
    PackageIdentityChanged(String),
    #[error("device identity or build state changed after preflight")]
    DeviceStateChanged,
    #[error("package installation state changed after preflight: {0}")]
    PackageStateChanged(String),
    #[error("cleanup plan changed after preflight")]
    PlanChanged,
    #[error("preflight observation timestamp is later than the requested validation time")]
    ClockBeforeObservation,
    #[error("device state could not be serialized for fingerprinting")]
    FingerprintSerialization,
}

/// Opaque, in-memory snapshot. It is evidence of an observation, never authorization to mutate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevicePreflightEvidence {
    approval_id: String,
    plan_id: String,
    plan_digest_sha256: String,
    device_id: DeviceId,
    device_fingerprint_sha256: String,
    package_observations: Vec<AndroidPackage>,
    package_identities: Vec<AndroidPackageIdentity>,
    observed_at_unix_ms: u64,
}

impl DevicePreflightEvidence {
    pub fn approval_id(&self) -> &str {
        &self.approval_id
    }
    pub fn plan_id(&self) -> &str {
        &self.plan_id
    }
    pub fn plan_digest_sha256(&self) -> &str {
        &self.plan_digest_sha256
    }
    pub fn device_id(&self) -> &DeviceId {
        &self.device_id
    }
    pub fn device_fingerprint_sha256(&self) -> &str {
        &self.device_fingerprint_sha256
    }
    pub fn observed_at_unix_ms(&self) -> u64 {
        self.observed_at_unix_ms
    }
    pub fn observed_package_count(&self) -> usize {
        self.package_observations.len()
    }
    pub fn observed_package_identity_count(&self) -> usize {
        self.package_identities.len()
    }
}

/// Performs host-side coordination around read-only device inspection.
#[derive(Clone, Copy, Debug, Default)]
pub struct DevicePreflightService;

impl DevicePreflightService {
    /// Captures the current device identity and exact package observations for an approved plan.
    ///
    /// The caller must first validate the approval through the trusted approval coordinator.
    /// This method independently checks the record's plan/device/time binding, but it does not
    /// replace principal, receipt, or session validation.
    pub async fn capture<B: DeviceBackend>(
        &self,
        backend: &B,
        plan: &CleanupPlan,
        approval: &PlanApprovalRecord,
        now_unix_ms: u64,
    ) -> Result<DevicePreflightEvidence, DevicePreflightError> {
        let digest = validate_approval_binding(plan, approval, now_unix_ms)?;
        let (device, info, packages, package_identities) =
            read_current_state(backend, plan).await?;
        let fingerprint = fingerprint_device(&device, &info)?;

        Ok(DevicePreflightEvidence {
            approval_id: approval.approval_id.clone(),
            plan_id: plan.plan_id.clone(),
            plan_digest_sha256: digest,
            device_id: plan.device_id.clone(),
            device_fingerprint_sha256: fingerprint,
            package_observations: packages,
            package_identities,
            observed_at_unix_ms: now_unix_ms,
        })
    }

    /// Re-reads the selected device and target packages and rejects any relevant state drift.
    ///
    /// This is a point-in-time read-only check. A future executor must repeat it immediately
    /// before every bounded batch; this evidence must never be treated as a reusable capability.
    pub async fn revalidate<B: DeviceBackend>(
        &self,
        backend: &B,
        evidence: &DevicePreflightEvidence,
        plan: &CleanupPlan,
        approval: &PlanApprovalRecord,
        now_unix_ms: u64,
    ) -> Result<(), DevicePreflightError> {
        let digest = validate_approval_binding(plan, approval, now_unix_ms)?;
        if evidence.approval_id != approval.approval_id
            || evidence.plan_id != plan.plan_id
            || evidence.plan_digest_sha256 != digest
            || evidence.device_id != plan.device_id
        {
            return Err(DevicePreflightError::PlanChanged);
        }
        if now_unix_ms < evidence.observed_at_unix_ms {
            return Err(DevicePreflightError::ClockBeforeObservation);
        }

        let (device, info, packages, package_identities) =
            read_current_state(backend, plan).await?;
        if fingerprint_device(&device, &info)? != evidence.device_fingerprint_sha256 {
            return Err(DevicePreflightError::DeviceStateChanged);
        }
        if packages != evidence.package_observations {
            let changed = evidence
                .package_observations
                .iter()
                .zip(packages.iter())
                .find(|(before, after)| before != after)
                .map(|(before, _)| before.package_name.clone())
                .or_else(|| {
                    evidence
                        .package_observations
                        .last()
                        .map(|item| item.package_name.clone())
                })
                .or_else(|| packages.last().map(|item| item.package_name.clone()))
                .unwrap_or_else(|| "unknown package".to_owned());
            return Err(DevicePreflightError::PackageStateChanged(changed));
        }
        if package_identities != evidence.package_identities {
            let changed = first_changed_identity(&evidence.package_identities, &package_identities);
            return Err(DevicePreflightError::PackageIdentityChanged(changed));
        }
        Ok(())
    }
}

fn validate_approval_binding(
    plan: &CleanupPlan,
    approval: &PlanApprovalRecord,
    now_unix_ms: u64,
) -> Result<String, DevicePreflightError> {
    if plan.is_executable
        || plan.items.is_empty()
        || plan.plan_id.trim().is_empty()
        || plan.created_at_unix_ms > approval.approved_at_unix_ms
        || approval.expires_at_unix_ms <= approval.approved_at_unix_ms
    {
        return Err(DevicePreflightError::InvalidPlan);
    }
    if approval.status == ApprovalStatus::Invalidated {
        return Err(DevicePreflightError::ApprovalInvalidated);
    }
    if now_unix_ms < approval.approved_at_unix_ms {
        return Err(DevicePreflightError::ApprovalNotYetValid);
    }
    if now_unix_ms >= approval.expires_at_unix_ms {
        return Err(DevicePreflightError::ApprovalExpired);
    }
    if approval.confirmed_at_unix_ms != Some(approval.approved_at_unix_ms)
        || approval
            .authenticated_principal_id
            .as_deref()
            .is_none_or(str::is_empty)
        || approval
            .confirmation_challenge_id
            .as_deref()
            .is_none_or(str::is_empty)
    {
        return Err(DevicePreflightError::ApprovalNotTrusted);
    }

    let digest = plan_digest(plan).map_err(|_| DevicePreflightError::InvalidPlan)?;
    if approval.plan_id != plan.plan_id
        || approval.device_id != plan.device_id
        || approval.plan_digest_sha256 != digest
        || approval.approved_item_count != plan.items.len()
    {
        return Err(DevicePreflightError::ApprovalBindingMismatch);
    }
    Ok(digest)
}

async fn read_current_state<B: DeviceBackend>(
    backend: &B,
    plan: &CleanupPlan,
) -> Result<
    (
        AndroidDevice,
        AndroidDeviceInfo,
        Vec<AndroidPackage>,
        Vec<AndroidPackageIdentity>,
    ),
    DevicePreflightError,
> {
    let devices = backend.list_devices().await.map_err(backend_error)?;
    let matching: Vec<_> = devices
        .into_iter()
        .filter(|device| device.id == plan.device_id)
        .collect();
    if matching.is_empty() {
        return Err(DevicePreflightError::DeviceUnavailable);
    }
    if matching.len() != 1 {
        return Err(DevicePreflightError::AmbiguousDevice);
    }
    let device = matching
        .into_iter()
        .next()
        .expect("one matching device was checked");
    if device.state != DeviceConnectionState::Device {
        return Err(DevicePreflightError::DeviceNotReady);
    }

    let info = backend
        .inspect_device(&plan.device_id)
        .await
        .map_err(backend_error)?;
    if info.id != plan.device_id {
        return Err(DevicePreflightError::DeviceIdentityMismatch);
    }

    let inventory = backend
        .list_packages(&plan.device_id)
        .await
        .map_err(backend_error)?;
    let mut observations = Vec::with_capacity(plan.items.len());
    let mut identities = Vec::with_capacity(plan.items.len());
    let mut targets = std::collections::BTreeSet::new();
    for item in &plan.items {
        let package_name = PackageName::new(item.package_name.clone())
            .map_err(|_| DevicePreflightError::InvalidPlan)?;
        if !targets.insert(package_name.as_str().to_owned()) {
            return Err(DevicePreflightError::InvalidPlan);
        }
        let matches: Vec<_> = inventory
            .iter()
            .filter(|package| package.package_name == package_name.as_str())
            .collect();
        if matches.is_empty() {
            return Err(DevicePreflightError::PackageNotInstalled(
                item.package_name.clone(),
            ));
        }
        if matches.len() != 1 {
            return Err(DevicePreflightError::DuplicatePackageObservation(
                item.package_name.clone(),
            ));
        }
        observations.push(matches[0].clone());
        let identity = backend
            .inspect_package_identity(&plan.device_id, &package_name)
            .await
            .map_err(backend_error)?
            .ok_or_else(|| {
                DevicePreflightError::PackageIdentityUnavailable(item.package_name.clone())
            })?;
        if identity.package_name != package_name
            || identity.apk_paths.is_empty()
            || identity.signer_sha256.is_empty()
            || !identity.installed_for_user
            || !identity
                .signer_sha256
                .iter()
                .all(|digest| is_sha256_digest(digest))
            || !identity
                .signer_sha256
                .windows(2)
                .all(|pair| pair[0] < pair[1])
            || !is_safe_android_path(&identity.code_path)
            || !identity.apk_paths.windows(2).all(|pair| pair[0] < pair[1])
            || identity.apk_paths.iter().any(|path| {
                !is_safe_android_path(path)
                    || !path.starts_with(&format!("{}/", identity.code_path.trim_end_matches('/')))
            })
        {
            return Err(DevicePreflightError::PackageIdentityUnavailable(
                item.package_name.clone(),
            ));
        }
        identities.push(identity);
    }
    observations.sort_by(|left, right| left.package_name.cmp(&right.package_name));
    identities.sort_by(|left, right| left.package_name.cmp(&right.package_name));
    Ok((device, info, observations, identities))
}

fn is_safe_android_path(value: &str) -> bool {
    !value.is_empty()
        && value.starts_with('/')
        && value.len() <= 4096
        && value.is_ascii()
        && !value.contains("//")
        && value.split('/').all(|segment| {
            segment.is_empty()
                || (segment != "."
                    && segment != ".."
                    && segment.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric()
                            || matches!(byte, b'.' | b'_' | b'-' | b'~' | b'+' | b'@' | b'=')
                    }))
        })
}

fn is_sha256_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn first_changed_identity(
    before: &[AndroidPackageIdentity],
    after: &[AndroidPackageIdentity],
) -> String {
    for previous in before {
        match after
            .iter()
            .find(|current| current.package_name == previous.package_name)
        {
            Some(current) if current == previous => {}
            _ => return previous.package_name.as_str().to_owned(),
        }
    }
    after
        .last()
        .map(|item| item.package_name.as_str().to_owned())
        .unwrap_or_else(|| "unknown package".to_owned())
}

fn fingerprint_device(
    device: &AndroidDevice,
    info: &AndroidDeviceInfo,
) -> Result<String, DevicePreflightError> {
    let bytes = serde_json::to_vec(&(device, info))
        .map_err(|_| DevicePreflightError::FingerprintSerialization)?;
    let digest = sha2::Sha256::digest(bytes);
    Ok(format!("{digest:x}"))
}

fn backend_error(error: CleanYourPhoneError) -> DevicePreflightError {
    DevicePreflightError::Backend(error.to_string())
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use clean_your_phone_core::{
        AndroidAppOp, AndroidPermission, DeviceConnectionState, LocalOperatorId, PackageOrigin,
        RequestedOperation, SafetyPolicy, SessionId,
    };
    use clean_your_phone_knowledge::{PackageClassification, PackageRisk};

    use super::*;
    use crate::analysis::{CleanupPlanItem, PlanPrecondition, ProposedAction};

    struct FixtureBackend {
        device: AndroidDevice,
        info: AndroidDeviceInfo,
        packages: Vec<AndroidPackage>,
        identity: Option<AndroidPackageIdentity>,
    }

    #[async_trait]
    impl DeviceBackend for FixtureBackend {
        async fn list_devices(&self) -> Result<Vec<AndroidDevice>, CleanYourPhoneError> {
            Ok(vec![self.device.clone()])
        }

        async fn inspect_device(
            &self,
            _: &DeviceId,
        ) -> Result<AndroidDeviceInfo, CleanYourPhoneError> {
            Ok(self.info.clone())
        }

        async fn list_packages(
            &self,
            _: &DeviceId,
        ) -> Result<Vec<AndroidPackage>, CleanYourPhoneError> {
            Ok(self.packages.clone())
        }

        async fn inspect_package_app_ops(
            &self,
            _: &DeviceId,
            _: &PackageName,
        ) -> Result<Vec<AndroidAppOp>, CleanYourPhoneError> {
            Ok(Vec::new())
        }

        async fn inspect_package_permissions(
            &self,
            _: &DeviceId,
            _: &PackageName,
        ) -> Result<Vec<AndroidPermission>, CleanYourPhoneError> {
            Ok(Vec::new())
        }

        async fn inspect_package_identity(
            &self,
            _: &DeviceId,
            _: &PackageName,
        ) -> Result<Option<AndroidPackageIdentity>, CleanYourPhoneError> {
            Ok(self.identity.clone())
        }
    }

    fn fixtures() -> (CleanupPlan, PlanApprovalRecord, FixtureBackend) {
        let device_id = DeviceId::new("fixture-device").unwrap();
        let plan = CleanupPlan {
            plan_id: "plan-preflight".to_owned(),
            device_id: device_id.clone(),
            created_at_unix_ms: 100,
            items: vec![CleanupPlanItem {
                package_name: "com.example.app".to_owned(),
                proposed_action: ProposedAction::DisablePackage,
                classification: PackageClassification::Bloatware,
                confidence: 90,
                risk: PackageRisk::Low,
                explanation: "Fixture candidate".to_owned(),
                evidence: Vec::new(),
                preconditions: PlanPrecondition {
                    package_must_be_installed: "com.example.app".to_owned(),
                    device_must_be_explicitly_selected: true,
                    inventory_must_be_revalidated_before_execution: true,
                },
                policy_decision: SafetyPolicy.evaluate(RequestedOperation::DisablePackage),
                requires_user_approval: true,
            }],
            is_executable: false,
        };
        let approval = PlanApprovalRecord {
            approval_id: "approval-preflight".to_owned(),
            plan_id: plan.plan_id.clone(),
            plan_digest_sha256: plan_digest(&plan).unwrap(),
            device_id: device_id.clone(),
            operator_id: LocalOperatorId::new("operator-test").unwrap(),
            session_id: SessionId::new("session-test").unwrap(),
            session_issued_at_unix_ms: 100,
            session_expires_at_unix_ms: 900,
            approved_at_unix_ms: 201,
            expires_at_unix_ms: 800,
            approved_item_count: 1,
            authenticated_principal_id: Some("principal-test".to_owned()),
            confirmation_challenge_id: Some("challenge-test".to_owned()),
            confirmed_at_unix_ms: Some(201),
            status: ApprovalStatus::Approved,
        };
        let backend = FixtureBackend {
            device: AndroidDevice {
                id: device_id.clone(),
                state: DeviceConnectionState::Device,
                product: Some("fixture-product".to_owned()),
                model: Some("Fixture Model".to_owned()),
                device: Some("fixture-device".to_owned()),
                transport_id: Some(1),
            },
            info: AndroidDeviceInfo {
                id: device_id,
                api_level: Some(32),
                android_release: Some("12".to_owned()),
                manufacturer: Some("Fixture OEM".to_owned()),
                model: Some("Fixture Model".to_owned()),
                product: Some("fixture-product".to_owned()),
                device: Some("fixture-device".to_owned()),
                build_id: Some("fixture-build".to_owned()),
                build_fingerprint: Some("fixture/fingerprint".to_owned()),
                security_patch: Some("2026-01-01".to_owned()),
            },
            packages: vec![AndroidPackage {
                package_name: "com.example.app".to_owned(),
                apk_path: Some("/data/app/example/base.apk".to_owned()),
                origin: PackageOrigin::User,
            }],
            identity: Some(AndroidPackageIdentity {
                package_name: PackageName::new("com.example.app").unwrap(),
                version_code: 42,
                version_name: Some("2.4.1".to_owned()),
                app_uid: 10123,
                android_user_id: 0,
                installed_for_user: true,
                enabled_state: 0,
                hidden_for_user: false,
                suspended_for_user: false,
                code_path: "/data/app/example".to_owned(),
                apk_paths: vec!["/data/app/example/base.apk".to_owned()],
                signer_sha256: vec!["a".repeat(64)],
            }),
        };
        (plan, approval, backend)
    }

    #[tokio::test]
    async fn captures_and_revalidates_unchanged_read_only_device_state() {
        let (plan, approval, backend) = fixtures();
        let service = DevicePreflightService;
        let evidence = service
            .capture(&backend, &plan, &approval, 250)
            .await
            .unwrap();
        assert_eq!(evidence.observed_package_count(), 1);
        assert_eq!(evidence.observed_package_identity_count(), 1);
        service
            .revalidate(&backend, &evidence, &plan, &approval, 300)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn rejects_package_inventory_drift() {
        let (plan, approval, backend) = fixtures();
        let evidence = DevicePreflightService
            .capture(&backend, &plan, &approval, 250)
            .await
            .unwrap();
        let mut changed = backend;
        changed.packages[0].apk_path = Some("/data/app/updated/base.apk".to_owned());
        assert!(matches!(
            DevicePreflightService
                .revalidate(&changed, &evidence, &plan, &approval, 300)
                .await,
            Err(DevicePreflightError::PackageStateChanged(_))
        ));
    }

    #[tokio::test]
    async fn rejects_package_version_and_signer_identity_drift() {
        let (plan, approval, backend) = fixtures();
        let evidence = DevicePreflightService
            .capture(&backend, &plan, &approval, 250)
            .await
            .unwrap();
        let mut changed = backend;
        let identity = changed.identity.as_mut().unwrap();
        identity.version_code += 1;
        identity.signer_sha256 = vec!["b".repeat(64)];
        assert_eq!(
            DevicePreflightService
                .revalidate(&changed, &evidence, &plan, &approval, 300)
                .await,
            Err(DevicePreflightError::PackageIdentityChanged(
                "com.example.app".to_owned()
            ))
        );
    }

    #[tokio::test]
    async fn rejects_preflight_when_live_package_identity_is_unavailable() {
        let (plan, approval, mut backend) = fixtures();
        backend.identity = None;
        assert_eq!(
            DevicePreflightService
                .capture(&backend, &plan, &approval, 250)
                .await
                .unwrap_err(),
            DevicePreflightError::PackageIdentityUnavailable("com.example.app".to_owned())
        );
    }

    #[tokio::test]
    async fn rejects_device_build_identity_drift() {
        let (plan, approval, backend) = fixtures();
        let evidence = DevicePreflightService
            .capture(&backend, &plan, &approval, 250)
            .await
            .unwrap();
        let mut changed = backend;
        changed.info.build_fingerprint = Some("different/fingerprint".to_owned());
        assert_eq!(
            DevicePreflightService
                .revalidate(&changed, &evidence, &plan, &approval, 300)
                .await,
            Err(DevicePreflightError::DeviceStateChanged)
        );
    }

    #[tokio::test]
    async fn rejects_an_untrusted_or_invalidated_approval_record() {
        let (plan, mut approval, backend) = fixtures();
        approval.confirmed_at_unix_ms = None;
        assert_eq!(
            DevicePreflightService
                .capture(&backend, &plan, &approval, 250)
                .await
                .unwrap_err(),
            DevicePreflightError::ApprovalNotTrusted
        );
        approval.confirmed_at_unix_ms = Some(201);
        approval.status = ApprovalStatus::Invalidated;
        assert_eq!(
            DevicePreflightService
                .capture(&backend, &plan, &approval, 250)
                .await
                .unwrap_err(),
            DevicePreflightError::ApprovalInvalidated
        );
    }

    #[tokio::test]
    async fn rejects_missing_target_package_before_capture() {
        let (plan, approval, mut backend) = fixtures();
        backend.packages.clear();
        assert_eq!(
            DevicePreflightService
                .capture(&backend, &plan, &approval, 250)
                .await
                .unwrap_err(),
            DevicePreflightError::PackageNotInstalled("com.example.app".to_owned())
        );
    }

    #[tokio::test]
    async fn rejects_duplicate_target_package_observations() {
        let (plan, approval, mut backend) = fixtures();
        backend.packages.push(backend.packages[0].clone());
        assert_eq!(
            DevicePreflightService
                .capture(&backend, &plan, &approval, 250)
                .await
                .unwrap_err(),
            DevicePreflightError::DuplicatePackageObservation("com.example.app".to_owned())
        );
    }

    #[tokio::test]
    async fn rejects_device_that_is_not_ready() {
        let (plan, approval, mut backend) = fixtures();
        backend.device.state = DeviceConnectionState::Unauthorized;
        assert_eq!(
            DevicePreflightService
                .capture(&backend, &plan, &approval, 250)
                .await
                .unwrap_err(),
            DevicePreflightError::DeviceNotReady
        );
    }

    #[tokio::test]
    async fn rejects_approval_at_expiry_boundary() {
        let (plan, approval, backend) = fixtures();
        assert_eq!(
            DevicePreflightService
                .capture(&backend, &plan, &approval, approval.expires_at_unix_ms)
                .await
                .unwrap_err(),
            DevicePreflightError::ApprovalExpired
        );
    }

    #[tokio::test]
    async fn rejects_preflight_revalidation_when_plan_is_changed() {
        let (plan, approval, backend) = fixtures();
        let evidence = DevicePreflightService
            .capture(&backend, &plan, &approval, 250)
            .await
            .unwrap();
        let mut changed_plan = plan.clone();
        changed_plan.items[0].explanation = "Changed after approval".to_owned();
        assert_eq!(
            DevicePreflightService
                .revalidate(&backend, &evidence, &changed_plan, &approval, 300)
                .await,
            Err(DevicePreflightError::ApprovalBindingMismatch)
        );
    }
}
