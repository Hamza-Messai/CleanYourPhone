//! Explicit, process-local approvals bound to the exact serialized cleanup plan.
//!
//! This module records authorization intent only. It does not create an executable plan, issue
//! bearer tokens, revalidate Android state, or execute device operations.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};

const DEFAULT_MAX_APPROVAL_RECORDS: usize = 1_024;

use clean_your_phone_core::{
    DeviceId, LocalOperator, LocalOperatorId, LocalOperatorSession, PackageName,
    RequestedOperation, SafetyPolicy, SessionId,
};
use clean_your_phone_knowledge::{PackageClassification, PackageRisk};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    analysis::CleanupPlan,
    session::{LocalSessionService, SessionServiceError},
    trust::{
        AuthenticatedPrincipal, HumanConfirmationChallenge, HumanConfirmationReceipt,
        TrustBoundaryError,
    },
};

/// Lifecycle state of an approval record.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Approved,
    Invalidated,
}

/// Approval evidence bound to one exact plan and one explicitly selected device.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PlanApprovalRecord {
    pub approval_id: String,
    pub plan_id: String,
    pub plan_digest_sha256: String,
    pub device_id: DeviceId,
    pub operator_id: LocalOperatorId,
    pub session_id: SessionId,
    pub session_issued_at_unix_ms: u64,
    pub session_expires_at_unix_ms: u64,
    pub approved_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub approved_item_count: usize,
    #[serde(default)]
    pub authenticated_principal_id: Option<String>,
    #[serde(default)]
    pub confirmation_challenge_id: Option<String>,
    #[serde(default)]
    pub confirmed_at_unix_ms: Option<u64>,
    pub status: ApprovalStatus,
}

/// Errors returned while recording or validating approval evidence.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum ApprovalError {
    #[error("approval identifier is invalid")]
    InvalidApprovalId,
    #[error("cleanup plan identifier is invalid")]
    InvalidPlanId,
    #[error("cleanup plan is empty, executable, or not approval-gated")]
    InvalidPlan,
    #[error("approval expiry must be later than its approval time")]
    InvalidExpiry,
    #[error("cleanup plan creation time is later than the approval time")]
    PlanCreatedAfterApproval,
    #[error("approval identifier already exists")]
    DuplicateApproval,
    #[error("approval record was not found")]
    NotFound,
    #[error("approval record has been invalidated")]
    Invalidated,
    #[error("approval record is not valid yet")]
    NotYetValid,
    #[error("approval record has expired")]
    Expired,
    #[error("approval belongs to a different device")]
    DeviceMismatch,
    #[error("cleanup plan does not match the approved plan digest")]
    PlanChanged,
    #[error("approval registry capacity must be greater than zero")]
    InvalidCapacity,
    #[error("approval registry has reached its configured capacity")]
    StoreFull,
    #[error("approval store lock was poisoned")]
    StoreUnavailable,
    #[error("approval is bound to a different operator or session")]
    SessionBindingMismatch,
    #[error("operator session is not valid for this approval operation: {0}")]
    Session(#[from] SessionServiceError),
    #[error("cleanup plan could not be serialized")]
    PlanSerialization,
    #[error("authenticated principal does not match the local operator")]
    PrincipalMismatch,
    #[error("human confirmation challenge has already been consumed")]
    ConfirmationAlreadyUsed,
    #[error("confirmation challenge registry has reached its configured capacity")]
    ConfirmationRegistryFull,
    #[error("trusted authentication or confirmation evidence is invalid: {0}")]
    Trust(#[from] TrustBoundaryError),
}

/// Opaque trusted evidence required to record or revalidate an approval.
///
/// Grouping these references keeps the trust boundary explicit without weakening any checks.
pub struct ApprovalTrustContext<'a> {
    pub operator: &'a LocalOperator,
    pub session_id: &'a SessionId,
    pub principal: &'a AuthenticatedPrincipal,
    pub challenge: &'a HumanConfirmationChallenge,
    pub receipt: &'a HumanConfirmationReceipt,
}

/// In-memory approval registry. Records are lost when the process exits.
///
/// Persistence and authenticated user identity are deliberately separate future concerns.
#[derive(Clone)]
pub struct PlanApprovalService {
    records: Arc<Mutex<BTreeMap<String, PlanApprovalRecord>>>,
    max_records: usize,
    sessions: LocalSessionService,
    consumed_confirmation_challenges: Arc<Mutex<BTreeSet<String>>>,
}

impl Default for PlanApprovalService {
    fn default() -> Self {
        Self {
            records: Arc::new(Mutex::new(BTreeMap::new())),
            max_records: DEFAULT_MAX_APPROVAL_RECORDS,
            sessions: LocalSessionService::default(),
            consumed_confirmation_challenges: Arc::new(Mutex::new(BTreeSet::new())),
        }
    }
}

impl PlanApprovalService {
    /// Creates an in-memory registry with an explicit, non-zero record limit.
    ///
    /// Capacity is shared by cloned service handles. Records are never evicted
    /// automatically because invalidated and expired approvals remain audit-relevant.
    pub fn with_capacity(max_records: usize) -> Result<Self, ApprovalError> {
        if max_records == 0 {
            return Err(ApprovalError::InvalidCapacity);
        }

        Ok(Self {
            records: Arc::new(Mutex::new(BTreeMap::new())),
            max_records,
            sessions: LocalSessionService::default(),
            consumed_confirmation_challenges: Arc::new(Mutex::new(BTreeSet::new())),
        })
    }

    /// Registers a local session in the same shared lifecycle registry used by approvals.
    ///
    /// Cloned approval services share this registry. Callers cannot substitute a different
    /// session registry when recording or validating an approval.
    pub fn start_session(
        &self,
        operator: LocalOperator,
        session: LocalOperatorSession,
        now_unix_ms: u64,
    ) -> Result<LocalOperatorSession, SessionServiceError> {
        self.sessions.start(operator, session, now_unix_ms)
    }

    /// Revokes a session in the registry bound to this approval service.
    pub fn revoke_session(
        &self,
        session_id: &SessionId,
        operator_id: &LocalOperatorId,
        revoked_at_unix_ms: u64,
    ) -> Result<LocalOperatorSession, SessionServiceError> {
        self.sessions
            .revoke(session_id, operator_id, revoked_at_unix_ms)
    }

    /// Records explicit approval for every approval-gated item in a non-executable plan.
    ///
    /// The caller must invoke this only after a real user confirmation. This API does not
    /// interpret an MCP tool call, agent message, or generated text as user approval.
    pub(crate) fn approve(
        &self,
        plan: &CleanupPlan,
        approval_id: impl Into<String>,
        approved_at_unix_ms: u64,
        expires_at_unix_ms: u64,
        operator: &LocalOperator,
        session_id: &SessionId,
    ) -> Result<PlanApprovalRecord, ApprovalError> {
        let active_session = self
            .sessions
            .validate(session_id, operator, approved_at_unix_ms)?;
        let approval_id = approval_id.into();
        if !is_valid_identifier(&approval_id) {
            return Err(ApprovalError::InvalidApprovalId);
        }
        if !is_valid_identifier(&plan.plan_id) {
            return Err(ApprovalError::InvalidPlanId);
        }
        if expires_at_unix_ms <= approved_at_unix_ms {
            return Err(ApprovalError::InvalidExpiry);
        }
        if plan.created_at_unix_ms > approved_at_unix_ms {
            return Err(ApprovalError::PlanCreatedAfterApproval);
        }
        let mut package_targets = BTreeSet::new();
        if plan.is_executable
            || plan.plan_id.trim().is_empty()
            || plan.items.is_empty()
            || plan.items.iter().any(|item| {
                PackageName::new(item.package_name.clone()).is_err()
                    || !package_targets.insert(item.package_name.as_str())
                    || item.confidence > 100
                    || !matches!(
                        &item.classification,
                        PackageClassification::Bloatware | PackageClassification::TrackingAnalytics
                    )
                    || !matches!(&item.risk, PackageRisk::Low | PackageRisk::Medium)
                    || !item.requires_user_approval
                    || item.package_name != item.preconditions.package_must_be_installed
                    || !item.preconditions.device_must_be_explicitly_selected
                    || !item
                        .preconditions
                        .inventory_must_be_revalidated_before_execution
                    || item.policy_decision
                        != SafetyPolicy.evaluate(RequestedOperation::DisablePackage)
            })
        {
            return Err(ApprovalError::InvalidPlan);
        }

        let digest = plan_digest(plan)?;
        let record = PlanApprovalRecord {
            approval_id: approval_id.clone(),
            plan_id: plan.plan_id.clone(),
            plan_digest_sha256: digest,
            device_id: plan.device_id.clone(),
            operator_id: operator.id().clone(),
            session_id: active_session.id().clone(),
            session_issued_at_unix_ms: active_session.issued_at_unix_ms(),
            session_expires_at_unix_ms: active_session.expires_at_unix_ms(),
            approved_at_unix_ms,
            expires_at_unix_ms,
            approved_item_count: plan.items.len(),
            authenticated_principal_id: None,
            confirmation_challenge_id: None,
            confirmed_at_unix_ms: None,
            status: ApprovalStatus::Approved,
        };

        let mut records = self
            .records
            .lock()
            .map_err(|_| ApprovalError::StoreUnavailable)?;
        if records.contains_key(&approval_id) {
            return Err(ApprovalError::DuplicateApproval);
        }
        if records.len() >= self.max_records {
            return Err(ApprovalError::StoreFull);
        }
        records.insert(approval_id, record.clone());
        Ok(record)
    }

    /// Records approval only when opaque authentication and human-confirmation evidence
    /// matches the exact plan, device, operator, and active local session.
    /// A confirmation challenge is single-use within this process-local service.
    pub fn approve_with_confirmation(
        &self,
        plan: &CleanupPlan,
        approval_id: impl Into<String>,
        approved_at_unix_ms: u64,
        expires_at_unix_ms: u64,
        trust: ApprovalTrustContext<'_>,
    ) -> Result<PlanApprovalRecord, ApprovalError> {
        let ApprovalTrustContext {
            operator,
            session_id,
            principal,
            challenge,
            receipt,
        } = trust;
        if principal.local_operator_id() != operator.id() {
            return Err(ApprovalError::PrincipalMismatch);
        }
        principal.validate_at(approved_at_unix_ms)?;
        let digest = plan_digest(plan)?;
        if challenge.plan_digest_sha256() != digest || challenge.device_id() != &plan.device_id {
            return Err(ApprovalError::Trust(TrustBoundaryError::ChallengeMismatch));
        }
        receipt.validate_for(
            challenge,
            principal,
            &digest,
            &plan.device_id,
            approved_at_unix_ms,
        )?;
        if expires_at_unix_ms > challenge.expires_at_unix_ms()
            || expires_at_unix_ms > principal.expires_at_unix_ms()
        {
            return Err(ApprovalError::InvalidExpiry);
        }

        let challenge_id = challenge.challenge_id().to_owned();
        let mut consumed = self
            .consumed_confirmation_challenges
            .lock()
            .map_err(|_| ApprovalError::StoreUnavailable)?;
        if consumed.contains(&challenge_id) {
            return Err(ApprovalError::ConfirmationAlreadyUsed);
        }
        if consumed.len() >= self.max_records {
            return Err(ApprovalError::ConfirmationRegistryFull);
        }

        let record = self.approve(
            plan,
            approval_id,
            approved_at_unix_ms,
            expires_at_unix_ms,
            operator,
            session_id,
        )?;
        let mut records = self
            .records
            .lock()
            .map_err(|_| ApprovalError::StoreUnavailable)?;
        let stored = records
            .get_mut(&record.approval_id)
            .ok_or(ApprovalError::NotFound)?;
        stored.authenticated_principal_id = Some(principal.principal_id().to_owned());
        stored.confirmation_challenge_id = Some(challenge_id.clone());
        stored.confirmed_at_unix_ms = Some(receipt.confirmed_at_unix_ms());
        let updated = stored.clone();
        consumed.insert(challenge_id);
        Ok(updated)
    }

    /// Revalidates the approval and its opaque evidence at the point of use.
    pub fn validate_with_confirmation(
        &self,
        approval_id: &str,
        plan: &CleanupPlan,
        selected_device: &DeviceId,
        now_unix_ms: u64,
        trust: ApprovalTrustContext<'_>,
    ) -> Result<PlanApprovalRecord, ApprovalError> {
        let ApprovalTrustContext {
            operator,
            session_id,
            principal,
            challenge,
            receipt,
        } = trust;
        if principal.local_operator_id() != operator.id() {
            return Err(ApprovalError::PrincipalMismatch);
        }
        let record = self.validate(
            approval_id,
            plan,
            selected_device,
            now_unix_ms,
            operator,
            session_id,
        )?;
        if record.authenticated_principal_id.as_deref() != Some(principal.principal_id())
            || record.confirmation_challenge_id.as_deref() != Some(challenge.challenge_id())
            || record.confirmed_at_unix_ms != Some(receipt.confirmed_at_unix_ms())
        {
            return Err(ApprovalError::Trust(TrustBoundaryError::ChallengeMismatch));
        }
        receipt.validate_for(
            challenge,
            principal,
            &record.plan_digest_sha256,
            selected_device,
            now_unix_ms,
        )?;
        Ok(record)
    }

    /// Validates that an approval still matches the exact plan, device, and validity window.
    pub(crate) fn validate(
        &self,
        approval_id: &str,
        plan: &CleanupPlan,
        selected_device: &DeviceId,
        now_unix_ms: u64,
        operator: &LocalOperator,
        session_id: &SessionId,
    ) -> Result<PlanApprovalRecord, ApprovalError> {
        let records = self
            .records
            .lock()
            .map_err(|_| ApprovalError::StoreUnavailable)?;
        let record = records.get(approval_id).ok_or(ApprovalError::NotFound)?;

        if &record.operator_id != operator.id() || &record.session_id != session_id {
            return Err(ApprovalError::SessionBindingMismatch);
        }
        let active_session = self.sessions.validate(session_id, operator, now_unix_ms)?;
        if active_session.issued_at_unix_ms() != record.session_issued_at_unix_ms
            || active_session.expires_at_unix_ms() != record.session_expires_at_unix_ms
        {
            return Err(ApprovalError::SessionBindingMismatch);
        }
        if record.status == ApprovalStatus::Invalidated {
            return Err(ApprovalError::Invalidated);
        }
        if now_unix_ms < record.approved_at_unix_ms {
            return Err(ApprovalError::NotYetValid);
        }
        if now_unix_ms >= record.expires_at_unix_ms {
            return Err(ApprovalError::Expired);
        }
        if selected_device != &record.device_id || plan.device_id != record.device_id {
            return Err(ApprovalError::DeviceMismatch);
        }
        if plan.plan_id != record.plan_id || plan_digest(plan)? != record.plan_digest_sha256 {
            return Err(ApprovalError::PlanChanged);
        }
        Ok(record.clone())
    }

    /// Invalidates an approval without deleting its audit-relevant record.
    pub fn invalidate(&self, approval_id: &str) -> Result<PlanApprovalRecord, ApprovalError> {
        let mut records = self
            .records
            .lock()
            .map_err(|_| ApprovalError::StoreUnavailable)?;
        let record = records
            .get_mut(approval_id)
            .ok_or(ApprovalError::NotFound)?;
        record.status = ApprovalStatus::Invalidated;
        Ok(record.clone())
    }

    /// Returns a snapshot of the approval records held by this process.
    pub fn records(&self) -> Result<Vec<PlanApprovalRecord>, ApprovalError> {
        let records = self
            .records
            .lock()
            .map_err(|_| ApprovalError::StoreUnavailable)?;
        Ok(records.values().cloned().collect())
    }
}

fn is_valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// SHA-256 over the complete Serde representation, including plan identity and all item evidence.
pub fn plan_digest(plan: &CleanupPlan) -> Result<String, ApprovalError> {
    let bytes = serde_json::to_vec(plan).map_err(|_| ApprovalError::PlanSerialization)?;
    let digest = Sha256::digest(bytes);
    Ok(format!("{digest:x}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{CleanupPlanItem, PlanPrecondition, ProposedAction};
    use crate::trust::{AuthenticationChallenge, AuthenticationMethod};
    use clean_your_phone_core::{
        LocalOperator, LocalOperatorId, LocalOperatorSession, PolicyDecision, PolicyReason,
        RiskTier, SessionId,
    };
    use clean_your_phone_knowledge::{PackageClassification, PackageRisk};

    fn authenticated_principal(
        principal_id: &str,
        operator_id: LocalOperatorId,
    ) -> AuthenticatedPrincipal {
        let challenge =
            AuthenticationChallenge::new(format!("auth-{principal_id}"), operator_id, 100, 1_000)
                .expect("test authentication challenge is valid");
        AuthenticatedPrincipal::verified(
            principal_id.to_owned(),
            &challenge,
            AuthenticationMethod::Passkey,
            150,
            900,
        )
        .expect("test principal is bound to its challenge")
    }

    fn session_context() -> (LocalOperator, SessionId, LocalOperatorSession) {
        let operator =
            LocalOperator::new(LocalOperatorId::new("operator-1").unwrap(), "Test operator")
                .unwrap();
        let session_id = SessionId::new("session-1").unwrap();
        let session =
            LocalOperatorSession::new(session_id.clone(), operator.id().clone(), 100, 1_000)
                .unwrap();
        (operator, session_id, session)
    }

    fn ensure_session(service: &PlanApprovalService, now: u64) -> (LocalOperator, SessionId) {
        let (operator, session_id, session) = session_context();
        match service.start_session(operator.clone(), session, now) {
            Ok(_) | Err(SessionServiceError::DuplicateSession) => {}
            Err(error) => panic!("failed to register test session: {error}"),
        }
        (operator, session_id)
    }

    fn approve(
        service: &PlanApprovalService,
        plan: &CleanupPlan,
        id: impl Into<String>,
        approved: u64,
        expires: u64,
    ) -> Result<PlanApprovalRecord, ApprovalError> {
        let (operator, session_id) = ensure_session(service, approved);
        service.approve(plan, id, approved, expires, &operator, &session_id)
    }

    fn validate(
        service: &PlanApprovalService,
        id: &str,
        plan: &CleanupPlan,
        device: &DeviceId,
        now: u64,
    ) -> Result<PlanApprovalRecord, ApprovalError> {
        let (operator, session_id) = ensure_session(service, now);
        service.validate(id, plan, device, now, &operator, &session_id)
    }

    fn plan() -> CleanupPlan {
        CleanupPlan {
            plan_id: "plan-001".to_owned(),
            device_id: DeviceId::new("test-device").unwrap(),
            created_at_unix_ms: 100,
            items: vec![CleanupPlanItem {
                package_name: "com.example.app".to_owned(),
                proposed_action: ProposedAction::DisablePackage,
                classification: PackageClassification::Bloatware,
                confidence: 90,
                risk: PackageRisk::Low,
                explanation: "Reviewed test package".to_owned(),
                evidence: Vec::new(),
                preconditions: PlanPrecondition {
                    package_must_be_installed: "com.example.app".to_owned(),
                    device_must_be_explicitly_selected: true,
                    inventory_must_be_revalidated_before_execution: true,
                },
                policy_decision: PolicyDecision::RequiresExplicitApproval {
                    risk: RiskTier::Low,
                    reason: PolicyReason::ReversibleChangeNeedsApproval,
                },
                requires_user_approval: true,
            }],
            is_executable: false,
        }
    }

    #[test]
    fn approval_is_bound_to_exact_plan_and_device() {
        let service = PlanApprovalService::default();
        let plan = plan();
        let record = approve(&service, &plan, "approval-1", 200, 500).unwrap();

        assert_eq!(record.plan_digest_sha256, plan_digest(&plan).unwrap());
        assert_eq!(
            validate(&service, "approval-1", &plan, &plan.device_id, 300).unwrap(),
            record
        );

        let mut changed = plan.clone();
        changed.items[0].explanation.push_str(" changed");
        assert_eq!(
            validate(&service, "approval-1", &changed, &plan.device_id, 300),
            Err(ApprovalError::PlanChanged)
        );

        let other_device = DeviceId::new("other-device").unwrap();
        assert_eq!(
            validate(&service, "approval-1", &plan, &other_device, 300),
            Err(ApprovalError::DeviceMismatch)
        );
    }

    #[test]
    fn approval_is_bound_to_the_same_operator_session_and_rejects_revocation() {
        let service = PlanApprovalService::default();
        let plan = plan();
        let (operator, session_id) = ensure_session(&service, 200);
        let record = service
            .approve(&plan, "approval-session", 200, 800, &operator, &session_id)
            .unwrap();
        assert_eq!(record.operator_id, *operator.id());
        assert_eq!(record.session_id, session_id);
        assert_eq!(record.session_issued_at_unix_ms, 100);
        assert_eq!(record.session_expires_at_unix_ms, 1_000);
        assert!(
            service
                .validate(
                    "approval-session",
                    &plan,
                    &plan.device_id,
                    300,
                    &operator,
                    &session_id
                )
                .is_ok()
        );
        let other =
            LocalOperator::new(LocalOperatorId::new("operator-2").unwrap(), "Other").unwrap();
        assert_eq!(
            service.validate(
                "approval-session",
                &plan,
                &plan.device_id,
                300,
                &other,
                &session_id
            ),
            Err(ApprovalError::SessionBindingMismatch)
        );
        let other_session = SessionId::new("other-session").unwrap();
        assert_eq!(
            service.validate(
                "approval-session",
                &plan,
                &plan.device_id,
                300,
                &operator,
                &other_session
            ),
            Err(ApprovalError::SessionBindingMismatch)
        );
        service
            .revoke_session(&session_id, operator.id(), 350)
            .unwrap();
        assert_eq!(
            service.validate(
                "approval-session",
                &plan,
                &plan.device_id,
                351,
                &operator,
                &session_id
            ),
            Err(ApprovalError::Session(SessionServiceError::InvalidSession(
                clean_your_phone_core::IdentityError::SessionRevoked
            )))
        );
    }
    #[test]
    fn cloned_approval_services_share_session_revocation_state() {
        let service = PlanApprovalService::default();
        let clone = service.clone();
        let plan = plan();
        let (operator, session_id) = ensure_session(&service, 200);
        service
            .approve(
                &plan,
                "approval-clone-session",
                200,
                800,
                &operator,
                &session_id,
            )
            .unwrap();

        clone
            .revoke_session(&session_id, operator.id(), 250)
            .unwrap();
        assert_eq!(
            service.validate(
                "approval-clone-session",
                &plan,
                &plan.device_id,
                251,
                &operator,
                &session_id
            ),
            Err(ApprovalError::Session(SessionServiceError::InvalidSession(
                clean_your_phone_core::IdentityError::SessionRevoked
            )))
        );
    }

    #[test]
    fn malformed_cleanup_plan_identifiers_are_rejected() {
        let service = PlanApprovalService::default();
        for (index, invalid_id) in ["", "   ", "plan id", "plan/../other", "plan\nsecond-line"]
            .into_iter()
            .enumerate()
        {
            let mut invalid_plan = plan();
            invalid_plan.plan_id = invalid_id.to_owned();
            assert_eq!(
                approve(
                    &service,
                    &invalid_plan,
                    format!("approval-plan-id-{index}"),
                    200,
                    500
                ),
                Err(ApprovalError::InvalidPlanId)
            );
        }

        let mut oversized = plan();
        oversized.plan_id = "p".repeat(129);
        assert_eq!(
            approve(&service, &oversized, "approval-oversized-plan-id", 200, 500),
            Err(ApprovalError::InvalidPlanId)
        );
    }

    #[test]
    fn approval_cannot_predate_plan_creation() {
        let service = PlanApprovalService::default();
        let mut future_plan = plan();
        future_plan.created_at_unix_ms = 201;

        assert_eq!(
            approve(&service, &future_plan, "approval-before-plan", 200, 500),
            Err(ApprovalError::PlanCreatedAfterApproval)
        );
    }

    #[test]
    fn approval_at_plan_creation_timestamp_is_valid() {
        let service = PlanApprovalService::default();
        let mut current_plan = plan();
        current_plan.created_at_unix_ms = 200;

        assert!(approve(&service, &current_plan, "approval-at-plan-time", 200, 500).is_ok());
    }

    #[test]
    fn approval_is_not_valid_before_its_approval_timestamp() {
        let service = PlanApprovalService::default();
        let plan = plan();
        approve(&service, &plan, "approval-1", 200, 500).unwrap();

        assert_eq!(
            validate(&service, "approval-1", &plan, &plan.device_id, 199),
            Err(ApprovalError::NotYetValid)
        );
        assert!(validate(&service, "approval-1", &plan, &plan.device_id, 200).is_ok());
    }

    #[test]
    fn approval_expires_at_the_exact_expiry_timestamp() {
        let service = PlanApprovalService::default();
        let plan = plan();
        approve(&service, &plan, "approval-1", 200, 500).unwrap();
        assert_eq!(
            validate(&service, "approval-1", &plan, &plan.device_id, 500),
            Err(ApprovalError::Expired)
        );
    }

    #[test]
    fn invalidation_preserves_the_record_and_blocks_validation() {
        let service = PlanApprovalService::default();
        let plan = plan();
        approve(&service, &plan, "approval-1", 200, 500).unwrap();

        let invalidated = service.invalidate("approval-1").unwrap();
        assert_eq!(invalidated.status, ApprovalStatus::Invalidated);
        assert_eq!(service.records().unwrap().len(), 1);
        assert_eq!(
            validate(&service, "approval-1", &plan, &plan.device_id, 300),
            Err(ApprovalError::Invalidated)
        );
    }

    #[test]
    fn duplicate_ids_and_plans_without_approval_gates_are_rejected() {
        let service = PlanApprovalService::default();
        let plan = plan();
        approve(&service, &plan, "approval-1", 200, 500).unwrap();
        assert_eq!(
            approve(&service, &plan, "approval-1", 200, 500),
            Err(ApprovalError::DuplicateApproval)
        );

        let mut ungated = plan.clone();
        ungated.items[0].requires_user_approval = false;
        assert_eq!(
            approve(&service, &ungated, "approval-2", 200, 500),
            Err(ApprovalError::InvalidPlan)
        );

        let mut policy_mismatch = plan;
        policy_mismatch.items[0].policy_decision = PolicyDecision::AllowReadOnly {
            risk: RiskTier::ReadOnly,
            reason: PolicyReason::ReadOnlyOperation,
        };
        assert_eq!(
            approve(&service, &policy_mismatch, "approval-3", 200, 500),
            Err(ApprovalError::InvalidPlan)
        );
    }

    #[test]
    fn malformed_or_duplicate_package_targets_cannot_be_approved() {
        let service = PlanApprovalService::default();
        let mut malformed = plan();
        malformed.items[0].package_name = "com.example;unsafe".to_owned();
        malformed.items[0].preconditions.package_must_be_installed =
            "com.example;unsafe".to_owned();
        assert_eq!(
            approve(&service, &malformed, "approval-malformed", 200, 500),
            Err(ApprovalError::InvalidPlan)
        );

        let mut duplicate = plan();
        duplicate.items.push(duplicate.items[0].clone());
        assert_eq!(
            approve(&service, &duplicate, "approval-duplicate-target", 200, 500),
            Err(ApprovalError::InvalidPlan)
        );
    }

    #[test]
    fn out_of_range_confidence_and_non_actionable_classifications_are_rejected() {
        let service = PlanApprovalService::default();
        let mut invalid_confidence = plan();
        invalid_confidence.items[0].confidence = 101;
        assert_eq!(
            approve(
                &service,
                &invalid_confidence,
                "approval-confidence",
                200,
                500
            ),
            Err(ApprovalError::InvalidPlan)
        );

        let mut invalid_classification = plan();
        invalid_classification.items[0].classification = PackageClassification::Essential;
        assert_eq!(
            approve(
                &service,
                &invalid_classification,
                "approval-classification",
                200,
                500
            ),
            Err(ApprovalError::InvalidPlan)
        );
    }

    #[test]
    fn registry_capacity_is_enforced_without_evicting_audit_records() {
        let service = PlanApprovalService::with_capacity(1).unwrap();
        let plan = plan();
        approve(&service, &plan, "approval-1", 200, 500).unwrap();

        assert_eq!(
            approve(&service, &plan, "approval-2", 200, 500),
            Err(ApprovalError::StoreFull)
        );
        assert_eq!(service.records().unwrap().len(), 1);
        assert!(validate(&service, "approval-1", &plan, &plan.device_id, 300).is_ok());

        service.invalidate("approval-1").unwrap();
        assert_eq!(
            approve(&service, &plan, "approval-3", 200, 500),
            Err(ApprovalError::StoreFull)
        );
        assert_eq!(service.records().unwrap().len(), 1);
        assert_eq!(
            validate(&service, "approval-1", &plan, &plan.device_id, 300),
            Err(ApprovalError::Invalidated)
        );
    }

    #[test]
    fn registry_rejects_zero_capacity() {
        assert!(matches!(
            PlanApprovalService::with_capacity(0),
            Err(ApprovalError::InvalidCapacity)
        ));
    }

    #[test]
    fn executable_or_empty_plans_cannot_be_approved() {
        let service = PlanApprovalService::default();
        let mut executable = plan();
        executable.is_executable = true;
        assert_eq!(
            approve(&service, &executable, "approval-1", 200, 500),
            Err(ApprovalError::InvalidPlan)
        );

        let mut empty = plan();
        empty.items.clear();
        assert_eq!(
            approve(&service, &empty, "approval-2", 200, 500),
            Err(ApprovalError::InvalidPlan)
        );
    }
    #[test]
    fn trusted_confirmation_is_required_and_single_use_for_approval() {
        use crate::trust::{HumanConfirmationChallenge, HumanConfirmationReceipt};
        let service = PlanApprovalService::default();
        let plan = plan();
        let (operator, session_id) = ensure_session(&service, 200);
        let principal = authenticated_principal("principal-1", operator.id().clone());
        let digest = plan_digest(&plan).unwrap();
        let challenge = HumanConfirmationChallenge::new(
            "confirmation-1",
            &principal,
            digest,
            plan.device_id.clone(),
            200,
            600,
        )
        .unwrap();
        let receipt = HumanConfirmationReceipt::verified(&challenge, &principal, 250).unwrap();

        let record = service
            .approve_with_confirmation(
                &plan,
                "trusted-approval-1",
                250,
                500,
                ApprovalTrustContext {
                    operator: &operator,
                    session_id: &session_id,
                    principal: &principal,
                    challenge: &challenge,
                    receipt: &receipt,
                },
            )
            .unwrap();
        assert_eq!(
            record.authenticated_principal_id.as_deref(),
            Some("principal-1")
        );
        assert_eq!(
            record.confirmation_challenge_id.as_deref(),
            Some("confirmation-1")
        );
        assert_eq!(record.confirmed_at_unix_ms, Some(250));

        assert!(
            service
                .validate_with_confirmation(
                    "trusted-approval-1",
                    &plan,
                    &plan.device_id,
                    300,
                    ApprovalTrustContext {
                        operator: &operator,
                        session_id: &session_id,
                        principal: &principal,
                        challenge: &challenge,
                        receipt: &receipt,
                    },
                )
                .is_ok()
        );

        assert_eq!(
            service.approve_with_confirmation(
                &plan,
                "trusted-approval-2",
                260,
                500,
                ApprovalTrustContext {
                    operator: &operator,
                    session_id: &session_id,
                    principal: &principal,
                    challenge: &challenge,
                    receipt: &receipt,
                },
            ),
            Err(ApprovalError::ConfirmationAlreadyUsed)
        );
    }

    #[test]
    fn trusted_confirmation_rejects_principal_operator_mismatch() {
        use crate::trust::{HumanConfirmationChallenge, HumanConfirmationReceipt};
        let service = PlanApprovalService::default();
        let plan = plan();
        let (operator, session_id) = ensure_session(&service, 200);
        let other_id = LocalOperatorId::new("operator-other").unwrap();
        let principal = authenticated_principal("principal-other", other_id);
        let challenge = HumanConfirmationChallenge::new(
            "confirmation-other",
            &principal,
            plan_digest(&plan).unwrap(),
            plan.device_id.clone(),
            200,
            600,
        )
        .unwrap();
        let receipt = HumanConfirmationReceipt::verified(&challenge, &principal, 250).unwrap();
        assert_eq!(
            service.approve_with_confirmation(
                &plan,
                "trusted-approval-mismatch",
                250,
                500,
                ApprovalTrustContext {
                    operator: &operator,
                    session_id: &session_id,
                    principal: &principal,
                    challenge: &challenge,
                    receipt: &receipt,
                },
            ),
            Err(ApprovalError::PrincipalMismatch)
        );
    }

    #[test]
    fn confirmation_expiry_caps_approval_expiry_without_consuming_failed_challenge() {
        use crate::trust::{HumanConfirmationChallenge, HumanConfirmationReceipt};
        let service = PlanApprovalService::default();
        let plan = plan();
        let (operator, session_id) = ensure_session(&service, 200);
        let principal = authenticated_principal("principal-expiry", operator.id().clone());
        let challenge = HumanConfirmationChallenge::new(
            "confirmation-expiry",
            &principal,
            plan_digest(&plan).unwrap(),
            plan.device_id.clone(),
            200,
            600,
        )
        .unwrap();
        let receipt = HumanConfirmationReceipt::verified(&challenge, &principal, 250).unwrap();

        assert_eq!(
            service.approve_with_confirmation(
                &plan,
                "approval-too-long",
                250,
                700,
                ApprovalTrustContext {
                    operator: &operator,
                    session_id: &session_id,
                    principal: &principal,
                    challenge: &challenge,
                    receipt: &receipt,
                },
            ),
            Err(ApprovalError::InvalidExpiry)
        );

        assert!(
            service
                .approve_with_confirmation(
                    &plan,
                    "approval-within-evidence-window",
                    250,
                    500,
                    ApprovalTrustContext {
                        operator: &operator,
                        session_id: &session_id,
                        principal: &principal,
                        challenge: &challenge,
                        receipt: &receipt,
                    },
                )
                .is_ok()
        );
    }

    #[test]
    fn confirmation_single_use_is_shared_across_cloned_services() {
        use crate::trust::{HumanConfirmationChallenge, HumanConfirmationReceipt};
        let service = PlanApprovalService::default();
        let clone = service.clone();
        let plan = plan();
        let (operator, session_id) = ensure_session(&service, 200);
        let principal = authenticated_principal("principal-clone", operator.id().clone());
        let challenge = HumanConfirmationChallenge::new(
            "confirmation-clone",
            &principal,
            plan_digest(&plan).unwrap(),
            plan.device_id.clone(),
            200,
            600,
        )
        .unwrap();
        let receipt = HumanConfirmationReceipt::verified(&challenge, &principal, 250).unwrap();

        service
            .approve_with_confirmation(
                &plan,
                "approval-clone-first",
                250,
                500,
                ApprovalTrustContext {
                    operator: &operator,
                    session_id: &session_id,
                    principal: &principal,
                    challenge: &challenge,
                    receipt: &receipt,
                },
            )
            .unwrap();
        assert_eq!(
            clone.approve_with_confirmation(
                &plan,
                "approval-clone-second",
                260,
                500,
                ApprovalTrustContext {
                    operator: &operator,
                    session_id: &session_id,
                    principal: &principal,
                    challenge: &challenge,
                    receipt: &receipt,
                },
            ),
            Err(ApprovalError::ConfirmationAlreadyUsed)
        );
    }
}
