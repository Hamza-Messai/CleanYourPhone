//! Deterministic refresh policy for signed repository metadata.
//!
//! Hosts should call this coordinator on application startup and resume. It applies continuity-
//! preserving root rotations before refreshing revocations and the repository index. It performs
//! bounded HTTPS refreshes only; it never activates knowledge packs or schedules device operations.
use crate::{
    repository_client::{
        ConditionalRepositoryIndexFetch, KnowledgeRepositoryClient, RepositoryClientError,
    },
    signed_knowledge::SignedKnowledgeService,
};
use clean_your_phone_trust_store::{
    RepositoryIndexStatus, RepositoryRefreshKind, RevocationSnapshotStatus, TrustStoreError,
};

/// Refresh metadata this many seconds before its signed expiry.
pub const DEFAULT_REFRESH_LEAD_SECONDS: u64 = 6 * 60 * 60;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RepositoryRefreshPolicy {
    pub refresh_before_expiry_seconds: u64,
}

impl Default for RepositoryRefreshPolicy {
    fn default() -> Self {
        Self {
            refresh_before_expiry_seconds: DEFAULT_REFRESH_LEAD_SECONDS,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RefreshPlan {
    pub revocation_snapshot_due: bool,
    pub repository_index_due: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub struct RefreshRunReport {
    /// Number of newly accepted root-key transitions; exact replays count as zero.
    pub root_rotations_applied: usize,
    pub revocation_snapshot: Option<RevocationSnapshotStatus>,
    pub repository_index: Option<RepositoryIndexStatus>,
}

#[derive(Debug, thiserror::Error)]
pub enum RefreshCoordinatorError {
    #[error("trust state could not be read: {0}")]
    Trust(#[from] TrustStoreError),
    #[error("repository refresh failed: {0}")]
    Repository(#[from] RepositoryClientError),
    #[error("{stream} refresh is deferred until Unix timestamp {retry_at_unix}")]
    RetryDeferred {
        stream: &'static str,
        retry_at_unix: u64,
    },
}

impl RepositoryRefreshPolicy {
    /// Missing, expired, future-dated, or near-expiry checkpoints are due immediately.
    /// A future-dated checkpoint is scheduled for refresh, but trust-store clock rollback
    /// checks still decide whether the refresh may be accepted.
    pub fn plan(
        &self,
        now_unix: u64,
        revocations: Option<RevocationSnapshotStatus>,
        index: Option<RepositoryIndexStatus>,
    ) -> RefreshPlan {
        RefreshPlan {
            revocation_snapshot_due: is_due(
                now_unix,
                revocations.map(|s| (s.issued_at_unix, s.expires_at_unix)),
                self.refresh_before_expiry_seconds,
            ),
            repository_index_due: is_due(
                now_unix,
                index.map(|s| (s.issued_at_unix, s.expires_at_unix)),
                self.refresh_before_expiry_seconds,
            ),
        }
    }
}

fn is_due(now: u64, window: Option<(u64, u64)>, lead: u64) -> bool {
    match window {
        None => true,
        Some((issued, expires)) => {
            expires <= issued
                || now < issued
                || now >= expires
                || expires.saturating_sub(now) <= lead
        }
    }
}

/// Calculates and executes due metadata refreshes. The root-rotation feed is fetched on every
/// invocation because a newly authorized successor may be required to verify the next trust
/// documents. Exact replays are idempotent. Rotations are applied before revocations, and
/// revocations before the index. Any failure stops the sequence so callers keep activation blocked.
pub async fn refresh_due(
    client: &KnowledgeRepositoryClient,
    service: &SignedKnowledgeService,
    root_rotation_path: &str,
    revocation_path: &str,
    index_path: &str,
    now_unix: u64,
    policy: RepositoryRefreshPolicy,
) -> Result<RefreshRunReport, RefreshCoordinatorError> {
    // Root succession must be applied first: the next signed revocation snapshot or index may
    // already be signed by the successor. The feed is safe to fetch repeatedly after PR #66.
    let root_rotations_applied = client
        .fetch_and_apply_root_rotations(service, root_rotation_path)
        .await?;

    let plan = policy.plan(
        now_unix,
        service.revocation_snapshot_status()?,
        service.repository_index_status()?,
    );

    let mut revocation_snapshot = None;
    let mut repository_index = None;
    if plan.revocation_snapshot_due {
        let retry = service.repository_refresh_attempt(RepositoryRefreshKind::Revocations)?;
        if let Some(state) = retry.filter(|state| now_unix < state.next_attempt_at_unix) {
            return Err(RefreshCoordinatorError::RetryDeferred {
                stream: "revocation snapshot",
                retry_at_unix: state.next_attempt_at_unix,
            });
        }
        match client
            .refresh_revocations(service, revocation_path, now_unix)
            .await
        {
            Ok(snapshot) => {
                service.clear_repository_refresh_failure(RepositoryRefreshKind::Revocations)?;
                revocation_snapshot = Some(snapshot);
            }
            Err(error) => {
                service.record_repository_refresh_failure(
                    RepositoryRefreshKind::Revocations,
                    now_unix,
                )?;
                return Err(error.into());
            }
        }
    }

    if plan.repository_index_due {
        let retry = service.repository_refresh_attempt(RepositoryRefreshKind::Index)?;
        if let Some(state) = retry.filter(|state| now_unix < state.next_attempt_at_unix) {
            return Err(RefreshCoordinatorError::RetryDeferred {
                stream: "repository index",
                retry_at_unix: state.next_attempt_at_unix,
            });
        }
        match client
            .fetch_signed_repository_index(service, index_path, None, now_unix)
            .await
        {
            Ok(fetched) => {
                let index = match fetched {
                    ConditionalRepositoryIndexFetch::NotModified { index, .. }
                    | ConditionalRepositoryIndexFetch::Modified { index, .. } => index,
                };
                service.clear_repository_refresh_failure(RepositoryRefreshKind::Index)?;
                repository_index = Some(RepositoryIndexStatus {
                    sequence: index.sequence,
                    issued_at_unix: index.issued_at_unix,
                    expires_at_unix: index.expires_at_unix,
                });
            }
            Err(error) => {
                service
                    .record_repository_refresh_failure(RepositoryRefreshKind::Index, now_unix)?;
                return Err(error.into());
            }
        }
    }

    Ok(RefreshRunReport {
        root_rotations_applied,
        revocation_snapshot,
        repository_index,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(issued: u64, expires: u64) -> RevocationSnapshotStatus {
        RevocationSnapshotStatus {
            sequence: 1,
            issued_at_unix: issued,
            expires_at_unix: expires,
        }
    }

    fn index(issued: u64, expires: u64) -> RepositoryIndexStatus {
        RepositoryIndexStatus {
            sequence: 1,
            issued_at_unix: issued,
            expires_at_unix: expires,
        }
    }

    #[test]
    fn missing_checkpoints_are_due() {
        let plan = RepositoryRefreshPolicy::default().plan(10_000, None, None);
        assert!(plan.revocation_snapshot_due);
        assert!(plan.repository_index_due);
    }

    #[test]
    fn refresh_starts_six_hours_before_expiry() {
        let policy = RepositoryRefreshPolicy::default();
        let now = 100_000;
        let near = now + DEFAULT_REFRESH_LEAD_SECONDS;
        let later = near + 1;
        assert!(
            policy
                .plan(now, Some(snapshot(1, near)), Some(index(1, near)))
                .revocation_snapshot_due
        );
        assert!(
            !policy
                .plan(now, Some(snapshot(1, later)), Some(index(1, later)))
                .repository_index_due
        );
    }

    #[test]
    fn expired_invalid_and_future_dated_checkpoints_are_due() {
        let policy = RepositoryRefreshPolicy::default();
        let now = 50_000;
        assert!(
            policy
                .plan(now, Some(snapshot(1, now)), Some(index(1, now)))
                .revocation_snapshot_due
        );
        assert!(
            policy
                .plan(
                    now,
                    Some(snapshot(60_000, 70_000)),
                    Some(index(60_000, 70_000))
                )
                .repository_index_due
        );
        assert!(
            policy
                .plan(now, Some(snapshot(100, 90)), Some(index(100, 90)))
                .repository_index_due
        );
    }

    #[test]
    fn valid_checkpoints_outside_refresh_window_are_not_due() {
        let policy = RepositoryRefreshPolicy::default();
        let now = 100_000;
        let expiry = now + DEFAULT_REFRESH_LEAD_SECONDS + 1;
        let plan = policy.plan(now, Some(snapshot(1, expiry)), Some(index(1, expiry)));
        assert!(!plan.revocation_snapshot_due);
        assert!(!plan.repository_index_due);
    }

    #[test]
    fn policy_lead_window_is_bounded_to_signed_metadata_lifetime() {
        assert_eq!(DEFAULT_REFRESH_LEAD_SECONDS, 21_600);
        assert!(DEFAULT_REFRESH_LEAD_SECONDS < 86_400);
    }
}
