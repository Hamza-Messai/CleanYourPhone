//! Trusted approval plus fresh device preflight checks before a future bounded batch.
//!
//! This module deliberately stops at a read-only gate. It does not expose an executor,
//! authorize mutations by itself, or make a point-in-time ADB observation atomic with a
//! subsequent device operation.

use clean_your_phone_core::{
    AuditEvent, AuditEventKind, AuditSink, CleanYourPhoneError, DeviceBackend, DeviceId,
    LocalOperator, SessionId,
};
use thiserror::Error;

use crate::{
    analysis::CleanupPlan,
    approval::PlanApprovalRecord,
    approval_flow::{TrustedApprovalCoordinator, TrustedApprovalFlowError, TrustedApprovalGrant},
    preflight::{DevicePreflightError, DevicePreflightEvidence, DevicePreflightService},
};

const DEFAULT_MAX_EVIDENCE_AGE_MS: u64 = 30_000;

/// Fail-closed errors from the trusted pre-execution gate.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum PreExecutionGuardError {
    #[error(transparent)]
    Approval(#[from] TrustedApprovalFlowError),
    #[error(transparent)]
    Preflight(#[from] DevicePreflightError),
    #[error("preflight evidence exceeded the configured maximum age")]
    StaleEvidence,
    #[error("maximum preflight evidence age must be greater than zero")]
    InvalidMaximumAge,
    #[error("could not append pre-execution audit event: {0}")]
    AuditFailure(String),
}

/// Request context shared by the read-only capture and per-batch revalidation gates.
///
/// The selected device, timestamp, operator, and session travel together so callers cannot
/// accidentally validate one identity while recording another context.
pub struct PreExecutionContext<'a> {
    pub selected_device: &'a DeviceId,
    pub now_unix_ms: u64,
    pub operator: &'a LocalOperator,
    pub session_id: &'a SessionId,
}

/// Opaque process-local evidence. It is not serializable and is not a mutation capability.
#[derive(Clone, Debug)]
pub struct PreExecutionEvidence {
    grant: TrustedApprovalGrant,
    preflight: DevicePreflightEvidence,
}

impl PreExecutionEvidence {
    pub fn observed_at_unix_ms(&self) -> u64 {
        self.preflight.observed_at_unix_ms()
    }

    pub fn target_package_count(&self) -> usize {
        self.preflight.observed_package_count()
    }
}

/// Result of a successful read-only check immediately preceding a future bounded batch.
///
/// This value records that checks passed at a timestamp; it is not an authorization token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreExecutionCheck {
    pub checked_at_unix_ms: u64,
    pub observed_at_unix_ms: u64,
    pub target_package_count: usize,
}

/// Coordinates trusted approval validation and fresh read-only device-state revalidation.
///
/// The default evidence lifetime is 30 seconds. Callers may choose a shorter positive lifetime.
/// Every batch must call check_before_batch again; successful earlier checks must not be reused.
#[derive(Clone, Debug)]
pub struct PreExecutionGuard {
    preflight: DevicePreflightService,
    maximum_evidence_age_ms: u64,
    audit: super::InMemoryAuditLog,
}

impl Default for PreExecutionGuard {
    fn default() -> Self {
        Self {
            preflight: DevicePreflightService,
            maximum_evidence_age_ms: DEFAULT_MAX_EVIDENCE_AGE_MS,
            audit: super::InMemoryAuditLog::default(),
        }
    }
}

impl PreExecutionGuard {
    /// Returns a clone-shared, bounded, privacy-preserving audit log for guard outcomes.
    pub fn audit_log(&self) -> super::InMemoryAuditLog {
        self.audit.clone()
    }

    fn append_audit(
        &self,
        occurred_at_unix_ms: u64,
        kind: AuditEventKind,
    ) -> Result<(), PreExecutionGuardError> {
        self.audit
            .append(AuditEvent {
                occurred_at_unix_ms,
                kind,
            })
            .map(|_| ())
            .map_err(|error: CleanYourPhoneError| {
                PreExecutionGuardError::AuditFailure(error.to_string())
            })
    }

    pub fn new(maximum_evidence_age_ms: u64) -> Result<Self, PreExecutionGuardError> {
        Self::new_with_audit_capacity(maximum_evidence_age_ms, super::DEFAULT_AUDIT_CAPACITY)
    }

    /// Creates a guard with an explicit bounded audit capacity for controlled deployments
    /// and deterministic fail-closed testing. Capacity exhaustion never evicts prior records.
    pub fn new_with_audit_capacity(
        maximum_evidence_age_ms: u64,
        audit_capacity: usize,
    ) -> Result<Self, PreExecutionGuardError> {
        if maximum_evidence_age_ms == 0 {
            return Err(PreExecutionGuardError::InvalidMaximumAge);
        }
        let audit = super::InMemoryAuditLog::with_capacity(audit_capacity)
            .map_err(|error| PreExecutionGuardError::AuditFailure(error.to_string()))?;
        Ok(Self {
            preflight: DevicePreflightService,
            maximum_evidence_age_ms,
            audit,
        })
    }

    /// Validates the opaque trusted grant before capturing read-only device preconditions.
    pub async fn capture<A, C, B>(
        &self,
        coordinator: &TrustedApprovalCoordinator<A, C>,
        backend: &B,
        grant: &TrustedApprovalGrant,
        plan: &CleanupPlan,
        context: PreExecutionContext<'_>,
    ) -> Result<PreExecutionEvidence, PreExecutionGuardError>
    where
        A: crate::trust::OperatorAuthenticator,
        C: crate::trust::HumanConfirmationProvider,
        B: DeviceBackend,
    {
        let PreExecutionContext {
            selected_device,
            now_unix_ms,
            operator,
            session_id,
        } = context;
        let result = async {
            let approval = coordinator.validate(
                grant,
                plan,
                selected_device,
                now_unix_ms,
                operator,
                session_id,
            )?;
            let preflight = self
                .preflight
                .capture(backend, plan, &approval, now_unix_ms)
                .await?;
            Ok::<_, PreExecutionGuardError>(PreExecutionEvidence {
                grant: grant.clone(),
                preflight,
            })
        }
        .await;

        match result {
            Ok(evidence) => {
                self.append_audit(
                    now_unix_ms,
                    AuditEventKind::PreflightCaptured {
                        target_package_count: evidence.target_package_count(),
                    },
                )?;
                Ok(evidence)
            }
            Err(error) => {
                self.append_audit(now_unix_ms, AuditEventKind::PreflightRejected)?;
                Err(error)
            }
        }
    }

    /// Revalidates approval/session/receipt first, then re-reads the device and target packages.
    ///
    /// Invoke immediately before each small batch. This narrows but cannot eliminate the
    /// time-of-check/time-of-use gap; a future executor must still stop on any unexpected state.
    pub async fn check_before_batch<A, C, B>(
        &self,
        coordinator: &TrustedApprovalCoordinator<A, C>,
        backend: &B,
        evidence: &PreExecutionEvidence,
        plan: &CleanupPlan,
        context: PreExecutionContext<'_>,
    ) -> Result<PreExecutionCheck, PreExecutionGuardError>
    where
        A: crate::trust::OperatorAuthenticator,
        C: crate::trust::HumanConfirmationProvider,
        B: DeviceBackend,
    {
        let PreExecutionContext {
            selected_device,
            now_unix_ms,
            operator,
            session_id,
        } = context;
        let result = async {
            let approval: PlanApprovalRecord = coordinator.validate(
                &evidence.grant,
                plan,
                selected_device,
                now_unix_ms,
                operator,
                session_id,
            )?;
            ensure_fresh(
                evidence.preflight.observed_at_unix_ms(),
                now_unix_ms,
                self.maximum_evidence_age_ms,
            )?;
            self.preflight
                .revalidate(backend, &evidence.preflight, plan, &approval, now_unix_ms)
                .await?;

            Ok::<_, PreExecutionGuardError>(PreExecutionCheck {
                checked_at_unix_ms: now_unix_ms,
                observed_at_unix_ms: evidence.preflight.observed_at_unix_ms(),
                target_package_count: evidence.preflight.observed_package_count(),
            })
        }
        .await;

        match result {
            Ok(check) => {
                self.append_audit(
                    now_unix_ms,
                    AuditEventKind::PreExecutionCheckPassed {
                        target_package_count: check.target_package_count,
                    },
                )?;
                Ok(check)
            }
            Err(error) => {
                self.append_audit(now_unix_ms, AuditEventKind::PreExecutionCheckRejected)?;
                Err(error)
            }
        }
    }
}

fn ensure_fresh(
    observed_at_unix_ms: u64,
    now_unix_ms: u64,
    maximum_age_ms: u64,
) -> Result<(), PreExecutionGuardError> {
    let age = now_unix_ms
        .checked_sub(observed_at_unix_ms)
        .ok_or(DevicePreflightError::ClockBeforeObservation)?;
    if age > maximum_age_ms {
        return Err(PreExecutionGuardError::StaleEvidence);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_evidence_lifetime() {
        assert_eq!(
            PreExecutionGuard::new(0).unwrap_err(),
            PreExecutionGuardError::InvalidMaximumAge,
        );
    }

    #[test]
    fn accepts_evidence_at_the_exact_age_boundary() {
        assert_eq!(ensure_fresh(100, 200, 100), Ok(()));
    }

    #[test]
    fn rejects_evidence_older_than_the_configured_limit() {
        assert_eq!(
            ensure_fresh(100, 201, 100),
            Err(PreExecutionGuardError::StaleEvidence),
        );
    }

    #[test]
    fn rejects_a_clock_value_before_the_observation() {
        assert_eq!(
            ensure_fresh(101, 100, 100),
            Err(PreExecutionGuardError::Preflight(
                DevicePreflightError::ClockBeforeObservation,
            )),
        );
    }

    #[test]
    fn guard_audit_log_records_only_count_or_outcome_events() {
        let guard = PreExecutionGuard::default();
        guard
            .append_audit(
                500,
                AuditEventKind::PreflightCaptured {
                    target_package_count: 2,
                },
            )
            .unwrap();
        let records = guard.audit_log().records().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].event.occurred_at_unix_ms, 500);
        assert_eq!(
            records[0].event.kind,
            AuditEventKind::PreflightCaptured {
                target_package_count: 2
            },
        );
    }

    #[test]
    fn custom_audit_capacity_rejects_zero() {
        assert!(matches!(
            PreExecutionGuard::new_with_audit_capacity(100, 0),
            Err(PreExecutionGuardError::AuditFailure(_)),
        ));
    }

    #[test]
    fn audit_capacity_failure_is_fail_closed_and_preserves_existing_records() {
        let guard = PreExecutionGuard::new_with_audit_capacity(100, 1).unwrap();
        guard
            .append_audit(
                500,
                AuditEventKind::PreflightCaptured {
                    target_package_count: 2,
                },
            )
            .unwrap();

        assert!(matches!(
            guard.append_audit(
                600,
                AuditEventKind::PreExecutionCheckPassed {
                    target_package_count: 2,
                }
            ),
            Err(PreExecutionGuardError::AuditFailure(_)),
        ));
        let records = guard.audit_log().records().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].sequence, 1);
        assert_eq!(records[0].event.occurred_at_unix_ms, 500);
    }

    #[test]
    fn cloned_guards_share_the_same_audit_capacity() {
        let first = PreExecutionGuard::new_with_audit_capacity(100, 1).unwrap();
        let second = first.clone();
        first
            .append_audit(500, AuditEventKind::PreflightRejected)
            .unwrap();

        assert!(matches!(
            second.append_audit(600, AuditEventKind::PreExecutionCheckRejected),
            Err(PreExecutionGuardError::AuditFailure(_)),
        ));
        assert_eq!(first.audit_log().records().unwrap().len(), 1);
    }
}
