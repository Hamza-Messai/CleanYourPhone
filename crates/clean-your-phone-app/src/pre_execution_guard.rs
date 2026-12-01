//! Trusted approval plus fresh device preflight checks before a future bounded batch.
//!
//! This module deliberately stops at a read-only gate. It does not expose an executor,
//! authorize mutations by itself, or make a point-in-time ADB observation atomic with a
//! subsequent device operation.

use clean_your_phone_core::{DeviceBackend, DeviceId, LocalOperator, SessionId};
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
#[derive(Clone, Copy, Debug)]
pub struct PreExecutionGuard {
    preflight: DevicePreflightService,
    maximum_evidence_age_ms: u64,
}

impl Default for PreExecutionGuard {
    fn default() -> Self {
        Self {
            preflight: DevicePreflightService,
            maximum_evidence_age_ms: DEFAULT_MAX_EVIDENCE_AGE_MS,
        }
    }
}

impl PreExecutionGuard {
    pub fn new(maximum_evidence_age_ms: u64) -> Result<Self, PreExecutionGuardError> {
        if maximum_evidence_age_ms == 0 {
            return Err(PreExecutionGuardError::InvalidMaximumAge);
        }
        Ok(Self {
            preflight: DevicePreflightService,
            maximum_evidence_age_ms,
        })
    }

    /// Validates the opaque trusted grant before capturing read-only device preconditions.
    pub async fn capture<A, C, B>(
        &self,
        coordinator: &TrustedApprovalCoordinator<A, C>,
        backend: &B,
        grant: &TrustedApprovalGrant,
        plan: &CleanupPlan,
        selected_device: &DeviceId,
        now_unix_ms: u64,
        operator: &LocalOperator,
        session_id: &SessionId,
    ) -> Result<PreExecutionEvidence, PreExecutionGuardError>
    where
        A: crate::trust::OperatorAuthenticator,
        C: crate::trust::HumanConfirmationProvider,
        B: DeviceBackend,
    {
        let approval = coordinator.validate(
            grant, plan, selected_device, now_unix_ms, operator, session_id,
        )?;
        let preflight = self.preflight.capture(backend, plan, &approval, now_unix_ms).await?;
        Ok(PreExecutionEvidence { grant: grant.clone(), preflight })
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
        selected_device: &DeviceId,
        now_unix_ms: u64,
        operator: &LocalOperator,
        session_id: &SessionId,
    ) -> Result<PreExecutionCheck, PreExecutionGuardError>
    where
        A: crate::trust::OperatorAuthenticator,
        C: crate::trust::HumanConfirmationProvider,
        B: DeviceBackend,
    {
        let approval: PlanApprovalRecord = coordinator.validate(
            &evidence.grant, plan, selected_device, now_unix_ms, operator, session_id,
        )?;
        ensure_fresh(
            evidence.preflight.observed_at_unix_ms(),
            now_unix_ms,
            self.maximum_evidence_age_ms,
        )?;
        self.preflight.revalidate(
            backend, &evidence.preflight, plan, &approval, now_unix_ms,
        ).await?;

        Ok(PreExecutionCheck {
            checked_at_unix_ms: now_unix_ms,
            observed_at_unix_ms: evidence.preflight.observed_at_unix_ms(),
            target_package_count: evidence.preflight.observed_package_count(),
        })
    }
}

fn ensure_fresh(
    observed_at_unix_ms: u64,
    now_unix_ms: u64,
    maximum_age_ms: u64,
) -> Result<(), PreExecutionGuardError> {
    let age = now_unix_ms.checked_sub(observed_at_unix_ms)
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
}
